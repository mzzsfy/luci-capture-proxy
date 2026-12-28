package plugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	dataVersionField = "version"
	dataSourceField  = "source"
	dataPayloadField = "data"
)

// Data 是带版本与来源的只读数据快照。
type Data[T any] struct {
	Version string
	Source  string
	Value   T
}

type dataEnvelope struct {
	Version string          `json:"version"`
	Source  string          `json:"source"`
	Data    json.RawMessage `json:"data"`
}

// DecodeStrict 严格解析插件参数；空输入视为未提供参数。
func DecodeStrict(data []byte, target any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	return decodeStrict(trimmed, target)
}

// LoadData 整文件读取并严格解析 version/source/data，失败时不返回部分结果。
func LoadData[T any](path string) (*Data[T], error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取数据文件: %w", err)
	}
	var envelope dataEnvelope
	if err := decodeStrict(content, &envelope); err != nil {
		return nil, fmt.Errorf("解析数据文件 envelope: %w", err)
	}
	if strings.TrimSpace(envelope.Version) == "" {
		return nil, fmt.Errorf("数据文件缺少 %s", dataVersionField)
	}
	if strings.TrimSpace(envelope.Source) == "" {
		return nil, fmt.Errorf("数据文件缺少 %s", dataSourceField)
	}
	if len(envelope.Data) == 0 || string(envelope.Data) == "null" {
		return nil, fmt.Errorf("数据文件缺少 %s", dataPayloadField)
	}
	var value T
	if err := decodeStrict(envelope.Data, &value); err != nil {
		return nil, fmt.Errorf("解析数据文件 %s: %w", dataPayloadField, err)
	}
	return &Data[T]{Version: envelope.Version, Source: envelope.Source, Value: value}, nil
}

func decodeStrict(content []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("存在多余内容")
		}
		return err
	}
	return nil
}
