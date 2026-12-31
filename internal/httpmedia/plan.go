package httpmedia

// Need 描述调用方对请求正文的实际处理需求。
type Need uint8

const (
	// NeedMatch 需要读取原始正文用于条件匹配或安全检查。
	NeedMatch Need = 1 << iota
	// NeedReplace 需要以文本替换正文。
	NeedReplace
	// NeedJSON 需要解析并合并 JSON 对象。
	NeedJSON
	// NeedForm 需要解析并修改 urlencoded 表单字段。
	NeedForm
)

// BodyContext 是判断是否读取、解析正文所需的请求上下文。
type BodyContext struct {
	Media         Media
	ContentLength int64
	Loaded        bool
	BodyBytes     int64
	Limit         int64
	HasTrailer    bool
	Encoded       bool
}

// BodyPlan 是正文读取与解析决定；Reason 非空表示当前需求应跳过。
type BodyPlan struct {
	Read   bool
	Parse  Kind
	Reason string
}

// Skipped 表示该需求不能执行。
func (p BodyPlan) Skipped() bool {
	return p.Reason != ""
}

// PlanBody 根据媒体类型、正文状态和消费者需求决定是否读取或解析正文。
func PlanBody(ctx BodyContext, need Need) BodyPlan {
	if ctx.Encoded {
		return skipped("压缩正文不支持匹配或修改")
	}
	switch need {
	case NeedMatch:
		if exceedsLimit(ctx) {
			return skipped("请求正文超过修改上限")
		}
		return BodyPlan{Read: !ctx.Loaded}
	case NeedReplace, NeedJSON, NeedForm:
	default:
		return skipped("不支持的请求体处理需求")
	}
	if ctx.HasTrailer {
		return skipped("带 Trailer 的请求不支持正文修改")
	}
	if exceedsLimit(ctx) {
		return skipped("请求正文超过修改上限")
	}
	switch need {
	case NeedReplace:
		switch ctx.Media.State {
		case StateMalformed:
			return skipped("Content-Type 格式非法，无法替换正文")
		case StateValid:
			if ctx.Media.Streaming() {
				return skipped("流式请求正文不支持文本替换")
			}
			if !ctx.Media.Textual() {
				return skipped("请求正文类型不支持文本替换")
			}
		}
		return BodyPlan{Read: !ctx.Loaded}
	case NeedJSON:
		if reason := structuredReason(ctx, KindJSON, "JSON 合并"); reason != "" {
			return skipped(reason)
		}
		if ctx.Media.Valid() && !ctx.Media.CharsetSupported() {
			return skipped("JSON 正文仅支持 UTF-8 字符集")
		}
		return BodyPlan{Read: !ctx.Loaded, Parse: KindJSON}
	case NeedForm:
		if reason := structuredReason(ctx, KindForm, "表单修改"); reason != "" {
			return skipped(reason)
		}
		if ctx.Media.Valid() && !ctx.Media.CharsetSupported() {
			return skipped("表单正文仅支持 UTF-8 字符集")
		}
		return BodyPlan{Read: !ctx.Loaded, Parse: KindForm}
	default:
		return skipped("不支持的请求体处理需求")
	}
}

func structuredReason(ctx BodyContext, want Kind, operation string) string {
	switch ctx.Media.State {
	case StateMalformed:
		return "Content-Type 格式非法，无法执行" + operation
	case StateMissing:
		if emptyBody(ctx) {
			return ""
		}
		if want == KindJSON {
			return "缺少 JSON Content-Type，无法合并正文"
		}
		return "缺少表单 Content-Type，无法修改正文"
	case StateValid:
		if ctx.Media.Streaming() {
			return "流式请求正文不支持" + operation
		}
		if ctx.Media.Kind != want {
			if want == KindJSON {
				return "请求正文类型不支持 JSON 合并"
			}
			return "请求正文类型不支持表单修改"
		}
		return ""
	default:
		return "Content-Type 状态非法"
	}
}

func emptyBody(ctx BodyContext) bool {
	if ctx.Loaded {
		return ctx.BodyBytes == 0
	}
	return ctx.ContentLength == 0
}

func exceedsLimit(ctx BodyContext) bool {
	if ctx.Limit <= 0 {
		return false
	}
	if ctx.Loaded {
		return ctx.BodyBytes > ctx.Limit
	}
	return ctx.ContentLength > ctx.Limit
}

func skipped(reason string) BodyPlan {
	return BodyPlan{Reason: reason}
}
