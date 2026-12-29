package protocolws

import (
	"encoding/binary"
	"math"
	"strconv"

	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

const (
	frameHeaderBytes = 2
	maskKeyBytes     = 4
	extLength16Bytes = 2
	extLength64Bytes = 8
	closeCodeBytes   = 2
	decimalBase      = 10

	lengthMask      = (1 << 7) - 1
	lengthCode16    = lengthMask - 1
	lengthCode64    = lengthMask
	maxInlineLength = lengthCode16 - 1

	finBit      = 1 << 7
	rsv1Bit     = 1 << 6
	rsv2Bit     = 1 << 5
	rsv3Bit     = 1 << 4
	maskBit     = 1 << 7
	opcodeMask  = (1 << 4) - 1
	length64MSB = uint64(1) << 63

	opcodeContinuation = 0x0
	opcodeText         = 0x1
	opcodeBinary       = 0x2
	opcodeClose        = 0x8
	opcodePing         = 0x9
	opcodePong         = 0xa

	kindText   = "text"
	kindBinary = "binary"
	kindClose  = "close"

	attrCode       = "code"
	attrCompressed = "compressed"
	attrTrue       = "true"
)

type parseState uint8

const (
	stateHeader parseState = iota
	stateExtLength
	stateMaskKey
	statePayload
)

type captureStream struct {
	state    parseState
	stopped  bool
	finished bool

	remainingData int
	maxRecords    int
	records       []plugin.CaptureRecord

	header           [frameHeaderBytes]byte
	headerFill       int
	extLength        [extLength64Bytes]byte
	extFill          int
	extNeed          int
	maskKey          [maskKeyBytes]byte
	maskFill         int
	payloadRemaining uint64
	maskOffset       int

	fin    bool
	masked bool
	opcode byte
	rsv1   bool
	rsv2   bool
	rsv3   bool

	messageActive     bool
	messageOpcode     byte
	messageData       []byte
	messageDataBytes  int64
	messageCompressed bool
	messageRSV        bool

	controlData []byte
}

func newCaptureStream(limits plugin.CaptureLimits) *captureStream {
	return &captureStream{
		remainingData: limits.MaxDataBytes,
		maxRecords:    limits.MaxRecords,
	}
}

func (s *captureStream) Write(p []byte) {
	for {
		if s.stopped {
			return
		}
		switch s.state {
		case stateHeader:
			if len(p) == 0 {
				return
			}
			n := copy(s.header[s.headerFill:], p)
			s.headerFill += n
			p = p[n:]
			if s.headerFill == len(s.header) {
				s.beginFrame()
			}
		case stateExtLength:
			if len(p) == 0 {
				return
			}
			n := copy(s.extLength[s.extFill:s.extNeed], p)
			s.extFill += n
			p = p[n:]
			if s.extFill == s.extNeed {
				s.completeExtendedLength()
			}
		case stateMaskKey:
			if len(p) == 0 {
				return
			}
			n := copy(s.maskKey[s.maskFill:], p)
			s.maskFill += n
			p = p[n:]
			if s.maskFill == len(s.maskKey) {
				s.maskOffset = 0
				s.enterPayload()
			}
		case statePayload:
			if s.payloadRemaining == 0 {
				s.completeFrame()
				continue
			}
			if len(p) == 0 {
				return
			}
			chunk := p
			if uint64(len(chunk)) > s.payloadRemaining {
				chunk = chunk[:int(s.payloadRemaining)]
			}
			s.consumePayload(chunk)
			s.payloadRemaining -= uint64(len(chunk))
			p = p[len(chunk):]
			if s.payloadRemaining == 0 {
				s.completeFrame()
			}
		default:
			return
		}
	}
}

func (s *captureStream) beginFrame() {
	first, second := s.header[0], s.header[1]
	s.fin = first&finBit != 0
	s.rsv1 = first&rsv1Bit != 0
	s.rsv2 = first&rsv2Bit != 0
	s.rsv3 = first&rsv3Bit != 0
	s.opcode = first & opcodeMask
	s.masked = second&maskBit != 0
	lengthCode := second & lengthMask

	if !s.validHeader(lengthCode) {
		s.abort()
		return
	}
	if isDataOpcode(s.opcode) {
		if s.opcode == opcodeContinuation {
			if !s.messageActive {
				s.abort()
				return
			}
		} else {
			if s.messageActive {
				s.abort()
				return
			}
			s.startMessage()
		}
		if s.rsv1 {
			s.messageCompressed = true
		}
		s.messageRSV = s.messageRSV || s.rsv1 || s.rsv2 || s.rsv3
	}
	if s.opcode == opcodeClose {
		s.controlData = s.controlData[:0]
	}

	switch lengthCode {
	case lengthCode16:
		s.extNeed = extLength16Bytes
		s.extFill = 0
		s.state = stateExtLength
	case lengthCode64:
		s.extNeed = extLength64Bytes
		s.extFill = 0
		s.state = stateExtLength
	default:
		s.payloadRemaining = uint64(lengthCode)
		s.afterLength()
	}
}

func (s *captureStream) validHeader(lengthCode byte) bool {
	if s.rsv2 || s.rsv3 {
		return false
	}
	switch s.opcode {
	case opcodeContinuation, opcodeText, opcodeBinary:
		return true
	case opcodeClose, opcodePing, opcodePong:
		return s.fin && !s.rsv1 && lengthCode <= maxInlineLength
	default:
		return false
	}
}

func (s *captureStream) startMessage() {
	s.messageActive = true
	s.messageOpcode = s.opcode
	s.messageData = nil
	s.messageDataBytes = 0
	s.messageCompressed = false
	s.messageRSV = false
}

func (s *captureStream) afterLength() {
	if s.masked {
		s.maskFill = 0
		s.state = stateMaskKey
		return
	}
	s.enterPayload()
}

func (s *captureStream) enterPayload() {
	s.state = statePayload
	if s.payloadRemaining == 0 {
		s.completeFrame()
	}
}

func (s *captureStream) completeExtendedLength() {
	if s.extNeed == extLength16Bytes {
		s.payloadRemaining = uint64(binary.BigEndian.Uint16(s.extLength[:extLength16Bytes]))
	} else {
		length := binary.BigEndian.Uint64(s.extLength[:extLength64Bytes])
		if length&length64MSB != 0 {
			s.abort()
			return
		}
		s.payloadRemaining = length
	}
	s.afterLength()
}

func (s *captureStream) consumePayload(chunk []byte) {
	switch s.opcode {
	case opcodeContinuation, opcodeText, opcodeBinary:
		s.appendMessageData(chunk)
	case opcodeClose:
		s.appendCloseData(chunk)
	}
	if s.masked {
		s.maskOffset = (s.maskOffset + len(chunk)) % maskKeyBytes
	}
}

func (s *captureStream) appendMessageData(chunk []byte) {
	s.messageDataBytes = addDataBytes(s.messageDataBytes, len(chunk))
	room := s.remainingData - len(s.messageData)
	if room <= 0 {
		return
	}
	take := len(chunk)
	if take > room {
		take = room
	}
	start := len(s.messageData)
	s.messageData = append(s.messageData, chunk[:take]...)
	if s.masked {
		for i := 0; i < take; i++ {
			s.messageData[start+i] ^= s.maskKey[(s.maskOffset+i)%maskKeyBytes]
		}
	}
}

func (s *captureStream) appendCloseData(chunk []byte) {
	for i, b := range chunk {
		if s.masked {
			b ^= s.maskKey[(s.maskOffset+i)%maskKeyBytes]
		}
		s.controlData = append(s.controlData, b)
	}
}

func addDataBytes(total int64, chunkLen int) int64 {
	if chunkLen <= 0 {
		return total
	}
	delta := int64(chunkLen)
	if delta > math.MaxInt64-total {
		return math.MaxInt64
	}
	return total + delta
}

func (s *captureStream) completeFrame() {
	switch {
	case isDataOpcode(s.opcode):
		if s.fin {
			s.finishMessage()
		}
	case s.opcode == opcodeClose:
		s.finishClose()
	}
	if s.stopped {
		return
	}
	s.state = stateHeader
	s.headerFill = 0
	s.extFill = 0
	s.maskFill = 0
}

func (s *captureStream) finishMessage() {
	kind := kindBinary
	if s.messageOpcode == opcodeText {
		kind = kindText
	}
	var attrs map[string]string
	if s.messageCompressed {
		attrs = map[string]string{attrCompressed: attrTrue}
	}
	record := plugin.CaptureRecord{
		Kind:       kind,
		Text:       s.messageOpcode == opcodeText && !s.messageRSV,
		Attributes: attrs,
		Data:       s.messageData,
		DataBytes:  s.messageDataBytes,
		Truncated:  int64(len(s.messageData)) < s.messageDataBytes,
	}
	s.messageActive = false
	s.messageData = nil
	s.messageDataBytes = 0
	s.messageCompressed = false
	s.messageRSV = false
	s.emit(record)
}

func (s *captureStream) finishClose() {
	payload := s.controlData
	reason := payload
	var attrs map[string]string
	if len(payload) >= closeCodeBytes {
		code := binary.BigEndian.Uint16(payload[:closeCodeBytes])
		attrs = map[string]string{attrCode: strconv.FormatUint(uint64(code), decimalBase)}
		reason = payload[closeCodeBytes:]
	}
	take := len(reason)
	if take > s.remainingData {
		take = s.remainingData
	}
	data := append([]byte(nil), reason[:take]...)
	record := plugin.CaptureRecord{
		Kind:       kindClose,
		Text:       true,
		Attributes: attrs,
		Data:       data,
		DataBytes:  int64(len(reason)),
		Truncated:  len(data) < len(reason),
	}
	s.controlData = nil
	s.emit(record)
}

func (s *captureStream) emit(record plugin.CaptureRecord) {
	if s.stopped {
		return
	}
	if len(s.records) >= s.maxRecords {
		s.stopped = true
		return
	}
	s.records = append(s.records, record)
	s.remainingData -= len(record.Data)
	if len(s.records) >= s.maxRecords {
		s.stopped = true
	}
}

func (s *captureStream) abort() {
	s.stopped = true
	s.messageActive = false
	s.messageData = nil
	s.messageDataBytes = 0
	s.messageCompressed = false
	s.messageRSV = false
	s.controlData = nil
}

func (s *captureStream) Finish() []plugin.CaptureRecord {
	if s.finished {
		return nil
	}
	s.finished = true
	s.stopped = true
	records := s.records
	s.records = nil
	s.messageData = nil
	s.messageActive = false
	s.controlData = nil
	return records
}

func isDataOpcode(opcode byte) bool {
	switch opcode {
	case opcodeContinuation, opcodeText, opcodeBinary:
		return true
	default:
		return false
	}
}
