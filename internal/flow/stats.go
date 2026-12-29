package flow

import (
	"context"
	"math"
	"net/http"
)

// Stats 是全部匹配记录的汇总；没有有效耗时时，平均值和最大值为空。
type Stats struct {
	Count         int64            `json:"count"`
	Failed        int64            `json:"failed"`
	RequestBytes  int64            `json:"request_bytes"`
	ResponseBytes int64            `json:"response_bytes"`
	MeanMS        *float64         `json:"mean_ms"`
	MaxMS         *int64           `json:"max_ms"`
	Statuses      map[string]int64 `json:"statuses"`
}

// Stats 按列表的过滤条件汇总整个快照，不应用分页。
func (s *Store) Stats(ctx context.Context, query Query) (Stats, error) {
	stats := Stats{Statuses: make(map[string]int64)}
	var durationSum float64
	var samples, maxMS int64
	err := scanFlowViews(ctx, s, query, (*queryFilter).matches, func(f *Summary) bool {
		stats.Count++
		stats.RequestBytes += f.RequestBytes
		stats.ResponseBytes += f.ResponseBytes
		stats.Statuses[statusGroup(f.Status)]++
		if failed(f.Status, f.Error) {
			stats.Failed++
		}
		if f.DurationMS >= 0 {
			samples++
			durationSum += float64(f.DurationMS)
			maxMS = max(maxMS, f.DurationMS)
		}
		return true
	})
	if err != nil {
		return Stats{}, err
	}
	if samples > 0 {
		mean := math.Round(durationSum*10/float64(samples)) / 10
		stats.MeanMS, stats.MaxMS = &mean, &maxMS
	}
	return stats, nil
}

func statusGroup(code int) string {
	if code == 0 {
		return "none"
	}
	if code < http.StatusContinue || code > maxHTTPStatus {
		return "other"
	}
	return [...]string{"", "1xx", "2xx", "3xx", "4xx", "5xx"}[code/statusClassSize]
}
