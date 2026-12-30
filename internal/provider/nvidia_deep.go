package provider

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/yetone/magpie/internal/lazyre"
	"github.com/yetone/magpie/internal/probelog"
)

// NVIDIA's hosted models go into maintenance at night: short probes can
// still answer, while real inference fails or the model only thinks past
// its output budget. The long test below sends a fresh, long, multi-step
// reasoning prompt and checks the answer against a locally computed
// ground truth, so neither a cached reply nor a placeholder passes.

const (
	nvidiaLongTestMaxTokens = 512
	nvidiaLongTestWait      = 120 * time.Second
	nvidiaLongTestParallel  = 2

	// nvidiaShortHintKey is shown with a short NVIDIA test that came back
	// with no final answer (only reasoning, or cut at its output limit).
	nvidiaShortHintKey = "No final answer in the short test; try the long inference test"
)

// IsNVIDIADeepTest reports whether p is NVIDIA NIM (the preset or its
// hosted endpoint), the only provider the long inference test is for.
func (p Provider) IsNVIDIADeepTest() bool {
	if p.Preset == "nvidia" {
		return true
	}
	host := HostOf(p.Base(Chat))
	return host == "integrate.api.nvidia.com" || strings.HasSuffix(host, ".integrate.api.nvidia.com")
}

// nvidiaDeepExpect is one deep test's ground truth: the nonce and the
// keyword the model must echo, and the integer answer computed locally
// from the same prompt.
type nvidiaDeepExpect struct {
	nonce   string
	keyword string
	want    int64
}

// nvidiaDeepCase is one generated long test: the prompt sent to the
// model, and the ground truth checked locally: the nonce, the keyword
// buried in the material, and the integer answer computed from the task
// data.
type nvidiaDeepCase struct {
	Prompt  string
	Nonce   string
	Keyword string
	Want    int64
}

// nvidiaDeepKeywordPrefix starts the keyword buried in the material:
// MAGPIE-KW- and 6 uppercase hex digits (plain ASCII, easy to copy).
const nvidiaDeepKeywordPrefix = "MAGPIE-KW-"

// nvidiaDeepErrorPrefix starts every error of a reply that came back
// but whose context result was wrong; the summary line repeats the
// reason after it.
const nvidiaDeepErrorPrefix = "上下文结果错误："

type nvidiaDeepKey struct{}

func withNVIDIADeepCheck(ctx context.Context, exp nvidiaDeepExpect) context.Context {
	return context.WithValue(ctx, nvidiaDeepKey{}, exp)
}

func nvidiaDeepExpectation(ctx context.Context) (nvidiaDeepExpect, bool) {
	exp, ok := ctx.Value(nvidiaDeepKey{}).(nvidiaDeepExpect)
	return exp, ok
}

// TestNVIDIADeep sends one long, fresh reasoning prompt to each model of
// an NVIDIA provider and checks each answer against the locally computed
// ground truth. Only NVIDIA providers may call it.
func (p Provider) TestNVIDIADeep(ctx context.Context, models []string) []Result {
	if !p.IsNVIDIADeepTest() {
		return []Result{{Error: "长文本推理测试仅支持 NVIDIA NIM 提供方"}}
	}
	if len(models) == 0 {
		return nil
	}
	ctx = withUnreached(p.ownRequests(p.Via(ctx), probelog.KindTest))
	out := make([]Result, len(models))
	sem := make(chan struct{}, nvidiaLongTestParallel)
	var wg sync.WaitGroup
	for i, model := range models {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if err := context.Cause(ctx); err != nil {
				out[i] = Result{Protocol: Chat, Model: model, Deep: true, Error: "not asked: " + err.Error()}
				return
			}
			out[i] = p.testNVIDIADeepOne(ctx, model)
		}()
	}
	wg.Wait()
	return out
}

func (p Provider) testNVIDIADeepOne(ctx context.Context, model string) Result {
	if pat, off := ModelDisabled(&p, model); off {
		return Result{Protocol: Chat, Model: model, Deep: true, Error: fmt.Sprintf("model %s/%s is disabled in magpie (it matches %q in Settings › Models › Disabled models)", p.ID, model, pat)}
	}
	if why := p.TestsAs(testClient(ctx)); why != "" {
		return Result{Protocol: Chat, Model: model, Deep: true, Error: why}
	}
	if p.retrievalOf(model) != "" {
		return Result{Protocol: Chat, Model: model, Deep: true, Error: "长文本推理测试只支持对话模型"}
	}
	if ref := testOnRef(ctx); ref != "" {
		if p.Account != nil {
			acct, found := p.accountNamed(ref)
			if !found {
				return Result{Protocol: Chat, Model: model, Deep: true, Error: fmt.Sprintf("no account %q", ref)}
			}
			return p.testNVIDIADeepOn(p.askedAs(ctx, acct), acct, model)
		}
		keyed, found := p.keyNamed(ref)
		if !found {
			return Result{Protocol: Chat, Model: model, Deep: true, Error: "no such key"}
		}
		return p.testNVIDIADeepOn(ctx, keyed, model)
	}
	if p.Account == nil {
		q, ok := p.keySeeing(Chat, model)
		if !ok {
			why := "no key that's on sees this model"
			if p.keysBarred(model) {
				why = KeysBarred
			}
			return Result{Protocol: Chat, Model: model, Deep: true, Error: why}
		}
		return p.testNVIDIADeepOn(p.askedAs(ctx, q), q, model)
	}
	accts := p.accountsForTest(model)
	if len(accts) == 0 {
		return Result{Protocol: Chat, Model: model, Deep: true, Error: AccountsBarred}
	}
	var first Result
	for i, acct := range accts {
		r := p.testNVIDIADeepOn(p.askedAs(ctx, acct), acct, model)
		if i == 0 {
			first = r
		}
		if r.OK || !testAccountQuotaError(r) || ctx.Err() != nil {
			return r
		}
	}
	return first
}

func (p Provider) testNVIDIADeepOn(ctx context.Context, q Provider, model string) Result {
	tc := buildNVIDIADeepPrompt()
	prompt, nonce, keyword, want := tc.Prompt, tc.Nonce, tc.Keyword, tc.Want
	base := Result{Protocol: Chat, Model: model, Deep: true, PromptChars: utf8.RuneCountInString(prompt)}
	baseURL := strings.TrimRight(q.Base(Chat), "/")
	if baseURL == "" {
		base.Error = "no Chat base URL for the long inference test"
		return base
	}
	sent := UpstreamName(p, model)
	payload, err := json.Marshal(map[string]any{
		"model":      sent,
		"messages":   []map[string]string{{"role": "user", "content": prompt}},
		"max_tokens": nvidiaLongTestMaxTokens,
	})
	if err != nil {
		base.Error = err.Error()
		return base
	}
	url := baseURL + "/chat/completions"
	qctx, body := q.tested(ctx, sent, url, string(payload))
	qctx = withNVIDIADeepCheck(qctx, nvidiaDeepExpect{nonce: nonce, keyword: keyword, want: want})
	r := probe(qctx, q, Chat, url, body, model, nvidiaLongTestWait)
	r.Deep = true
	r.PromptChars = base.PromptChars
	if r.Protocol == "" {
		r.Protocol = Chat
	}
	// a final reply gets the result line: right or wrong, with why
	if r.ContextOK != nil {
		r.Summary = nvidiaDeepSummary(model, r.Protocol, r.Millis, *r.ContextOK, r.Error)
	}
	return r
}

// ---------------------------------------------------------------------------
// Prompt generation and local ground truth

var nvidiaDeepSentences = []string{
	"清晨的雾从河面升起，沿岸的灯塔在潮湿的空气里慢慢显出轮廓。",
	"研究站每天记录风向、湿度与光照，并把异常数据留给第二天的值班人员复核。",
	"老城的石桥由三段拱券组成，桥面石板的缝隙里长着耐旱的苔藓。",
	"图书馆把新到的书按主题分区上架，借阅记录则保存在入口处的木柜里。",
	"山谷中的气象站每隔一小时发回一组读数，通信中断时会自动缓存并在恢复后补发。",
	"港口调度室根据潮汐表安排船只进出，遇到大风预警就提前调整泊位。",
	"实验室的恒温箱保持固定的温度，值班员每四小时检查一次传感器的漂移。",
	"铁路沿线的信号灯由区间控制中心统一管理，夜间会切换为低功耗巡检模式。",
	"农场的灌溉系统按土壤湿度启动，水泵运行时间被记入当天的维护日志。",
	"博物馆的修复师用细毛刷清理壁画表面的灰尘，再以低浓度溶剂处理边缘。",
	"山顶的天文台在日落前打开圆顶，观测计划由值班天文学家在前一晚拟定。",
	"仓库的盘点机器人沿着地面磁条行进，把货架编号与数量同步到本地服务器。",
	"渔村的小码头每天清晨都很忙，返航的船只要先过秤再把渔获送进冷库。",
	"植物园的温室通过天窗调节通风，热带区的喷雾系统在正午前后各运行一次。",
	"数据中心把温度与功耗指标汇总到监控面板，超过阈值时发出分级告警。",
	"学校的科学教室保存着一批旧望远镜，镜筒上的刻度仍然清晰可辨。",
	"沙漠边缘的观测点依靠太阳能供电，电池容量会在沙尘天气后明显下降。",
	"旧车站的钟楼每小时敲响一次，维修工定期给齿轮上油并校对走时误差。",
	"海洋调查船在航线沿途投放浮标，每个浮标按固定周期回传水温和盐度。",
	"印刷厂的车间保持恒湿，纸张在进入印刷机之前要静置整整一天。",
	"林场的护林员沿固定路线巡护，记录树木病虫害与溪流水位的变化。",
	"机场的跑道灯在夜间逐段点亮，维护车辆在航班间隙检查灯具与标线。",
	"城市的水务中心监测管网压力，压力骤降时自动定位可能泄漏的管段。",
	"山间的索道站每天开始运营前都要空载试运行，确认制动与通信正常。",
}

func nvidiaCryptoInt(max int64) int64 {
	if max <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(max))
	if err != nil {
		return 0
	}
	return n.Int64()
}

func digitSum(n int) int {
	s := 0
	for n > 0 {
		s += n % 10
		n /= 10
	}
	return s
}

// nvidiaDeepKeyword returns a fresh keyword: MAGPIE-KW- and 6 uppercase
// hex digits from crypto/rand.
func nvidiaDeepKeyword() string {
	var raw [3]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t := uint64(time.Now().UnixNano())
		for i := range raw {
			raw[i] = byte(t >> (uint(i) * 8))
		}
	}
	return nvidiaDeepKeywordPrefix + strings.ToUpper(hex.EncodeToString(raw[:]))
}

// buildNVIDIADeepPrompt returns a fresh prompt with its ground truth:
// a new nonce and a new keyword buried in the material, and the integer
// answer computed locally from the same random data. Every call uses new
// values, so a cached or stale reply cannot match.
func buildNVIDIADeepPrompt() nvidiaDeepCase {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		// crypto/rand never fails on supported platforms; fall back to time
		for i := range raw {
			raw[i] = byte(time.Now().UnixNano() >> (uint(i) % 8 * 8))
		}
	}
	nonce := hex.EncodeToString(raw[:])
	keyword := nvidiaDeepKeyword()
	offset := nvidiaCryptoInt(9000) + 1000

	xs := make([]int, 12)
	ws := make([]int, 12)
	want := offset
	for i := range xs {
		xs[i] = int(nvidiaCryptoInt(900)) + 100
		ws[i] = int(nvidiaCryptoInt(8)) + 2
		if digitSum(xs[i])%2 == 1 {
			want += int64(ws[i] * xs[i])
		}
	}

	// Material lines; the keyword is buried at a line boundary in the
	// middle stretch of the material (35%–85% of its length), far from
	// the task data and from both ends, and appears exactly once.
	var lines []string
	total := 0
	for total < 2600 {
		line := nvidiaDeepSentences[nvidiaCryptoInt(int64(len(nvidiaDeepSentences)))]
		if nvidiaCryptoInt(3) == 0 {
			line += fmt.Sprintf("（观测编号 %d，记录值 %d）", nvidiaCryptoInt(9000)+1000, nvidiaCryptoInt(900)+100)
		}
		lines = append(lines, line)
		total += utf8.RuneCountInString(line) + 1
	}
	lo, hi := total*35/100, total*85/100
	target := lo + int(nvidiaCryptoInt(int64(hi-lo+1)))
	at, seen := len(lines)-1, 0
	for i, line := range lines {
		seen += utf8.RuneCountInString(line) + 1
		if seen >= target {
			at = i
			break
		}
	}
	if at < 1 {
		at = 1
	}
	keywordLine := fmt.Sprintf("（记录：本段材料的关键词为 %s）", keyword)
	lines = append(lines[:at], append([]string{keywordLine}, lines[at:]...)...)
	material := strings.Join(lines, "\n") + "\n"

	var b strings.Builder
	fmt.Fprintf(&b, "你是严谨的推理助手。请阅读下面的材料，并严格完成数据计算任务。\n\n【材料】\n%s\n【任务数据】\n", material)
	for i := range xs {
		fmt.Fprintf(&b, "第%d项：数值 %d，权重 %d\n", i+1, xs[i], ws[i])
	}
	fmt.Fprintf(&b, "\n【规则】\n1. 只保留“各位数字之和为奇数”的数值（例如 137：1+3+7=11 为奇数，保留；246：2+4+6=12 为偶数，丢弃）。\n2. 对每个保留项计算：权重 × 数值。\n3. 把所有保留项的乘积相加，再加上偏移量 offset = %d。\n4. 将最终整数、本次校验码 nonce 和材料中埋入的关键词输出为 JSON：{\"nonce\":\"%s\",\"keyword\":\"<关键词>\",\"value\":<最终整数>}。\n5. 关键词是材料中唯一一处“关键词为 …”所标注的字符串，格式为 MAGPIE-KW- 加 6 位大写十六进制字母或数字，请原样抄写并区分大小写。\n只输出这个 JSON，不要输出解释、步骤或其他文字。\n", offset, nonce)
	return nvidiaDeepCase{Prompt: b.String(), Nonce: nonce, Keyword: keyword, Want: want}
}

// ---------------------------------------------------------------------------
// Reply reading and validation

var nvidiaMaintenanceRe = lazyre.New(`(?i)(思考过长|思考时间过长|思考超出|推理过长|thinking too long|thought too long|reasoning too long|reasoning exceeded|reasoning is too long|thinking exceeded|reasoning budget)`)

func nvidiaIsMaintenance(s string) bool {
	return nvidiaMaintenanceRe.MatchString(s)
}

type nvidiaCompletion struct {
	content   string
	reasoning string
	finish    string
	errMsg    string
	raw       string
}

func nvidiaJSONText(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Text    string `json:"text"`
		Content string `json:"content"`
	}
	if json.Unmarshal(raw, &parts) == nil {
		var b strings.Builder
		for _, p := range parts {
			if p.Text != "" {
				b.WriteString(p.Text)
			} else {
				b.WriteString(p.Content)
			}
		}
		return b.String()
	}
	return ""
}

func readNVIDIACompletion(r io.Reader, stream bool) nvidiaCompletion {
	data, err := io.ReadAll(io.LimitReader(r, 4<<20))
	if err != nil {
		return nvidiaCompletion{errMsg: "读取回复失败: " + err.Error()}
	}
	raw := string(data)
	if !stream {
		var resp struct {
			Error   json.RawMessage `json:"error"`
			Choices []struct {
				Message struct {
					Content          json.RawMessage `json:"content"`
					ReasoningContent string          `json:"reasoning_content"`
					Reasoning        string          `json:"reasoning"`
				} `json:"message"`
				FinishReason string `json:"finish_reason"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(data, &resp); err != nil {
			if nvidiaIsMaintenance(raw) {
				return nvidiaCompletion{errMsg: "NVIDIA 维护中：模型提示思考过长（" + strings.TrimSpace(shortText(raw, 200)) + "）", raw: raw}
			}
			return nvidiaCompletion{errMsg: "回复不是有效的模型 JSON（可能是 NVIDIA 维护占位）", raw: raw}
		}
		out := nvidiaCompletion{raw: raw}
		if len(resp.Error) > 0 && string(resp.Error) != "null" {
			msg := strings.TrimSpace(string(resp.Error))
			out.errMsg = APIError(data, msg)
			if nvidiaIsMaintenance(out.errMsg) || nvidiaIsMaintenance(raw) {
				out.errMsg = "NVIDIA 维护中：模型提示思考过长（" + msg + "）"
			}
			return out
		}
		if len(resp.Choices) == 0 {
			out.errMsg = "模型回复中没有 choices"
			return out
		}
		c := resp.Choices[len(resp.Choices)-1]
		out.content = nvidiaJSONText(c.Message.Content)
		out.reasoning = c.Message.ReasoningContent
		if out.reasoning == "" {
			out.reasoning = c.Message.Reasoning
		}
		out.finish = c.FinishReason
		return out
	}
	// Chat Completions SSE stream
	out := nvidiaCompletion{raw: raw}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	var content, reasoning strings.Builder
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var ev struct {
			Type    string          `json:"type"`
			Error   json.RawMessage `json:"error"`
			Choices []struct {
				Delta struct {
					Content          json.RawMessage `json:"content"`
					ReasoningContent string          `json:"reasoning_content"`
					Reasoning        string          `json:"reasoning"`
				} `json:"delta"`
				FinishReason string `json:"finish_reason"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(payload), &ev) != nil {
			continue
		}
		if ev.Type == "error" || len(ev.Error) > 0 && string(ev.Error) != "null" {
			msg := APIError([]byte(payload), "error in the stream")
			if nvidiaIsMaintenance(msg) || nvidiaIsMaintenance(payload) {
				msg = "NVIDIA 维护中：模型提示思考过长（" + msg + "）"
			}
			out.errMsg = msg
			return out
		}
		for _, c := range ev.Choices {
			content.WriteString(nvidiaJSONText(c.Delta.Content))
			if c.Delta.ReasoningContent != "" {
				reasoning.WriteString(c.Delta.ReasoningContent)
			} else if c.Delta.Reasoning != "" {
				reasoning.WriteString(c.Delta.Reasoning)
			}
			if c.FinishReason != "" {
				out.finish = c.FinishReason
			}
		}
	}
	out.content = content.String()
	out.reasoning = reasoning.String()
	if err := sc.Err(); err != nil {
		out.errMsg = "读取流式回复失败: " + err.Error()
	}
	return out
}

func shortText(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

// lastJSONObjectWith finds the last complete JSON object in s that has
// nonce and value fields (models may wrap the answer in prose or a code
// fence; the final object is the answer).
func lastJSONObjectWith(s string) (map[string]json.RawMessage, bool) {
	var last map[string]json.RawMessage
	var found bool
	depth := 0
	start := -1
	inStr, esc := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			if esc {
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			if depth > 0 {
				inStr = true
			}
		case '{':
			if depth == 0 {
				start = i
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 && start >= 0 {
					var m map[string]json.RawMessage
					if json.Unmarshal([]byte(s[start:i+1]), &m) == nil {
						if _, ok := m["nonce"]; ok {
							if _, ok := m["value"]; ok {
								last, found = m, true
							}
						}
					}
				}
			}
		}
	}
	return last, found
}

func jsonInt64(raw json.RawMessage) (int64, bool) {
	var num json.Number
	if err := json.Unmarshal(raw, &num); err == nil {
		if v, err := strconv.ParseInt(num.String(), 10, 64); err == nil {
			return v, true
		}
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
			return v, true
		}
	}
	return 0, false
}

// nvidiaDeepVerdict validates a 2xx deep-test reply against exp. It is
// called from probeOnce with the response body still unread. contextOK
// is nil when the model gave no final reply (error body, empty content,
// reasoning only, cut at its limit, maintenance text); once there is a
// final reply it says whether the context result was right.
func nvidiaDeepVerdict(r io.Reader, stream bool, exp nvidiaDeepExpect) (ok bool, contextOK *bool, errText, finish string, outChars int) {
	comp := readNVIDIACompletion(r, stream)
	finish = comp.finish
	outChars = utf8.RuneCountInString(comp.content)
	if outChars == 0 && comp.reasoning != "" {
		outChars = utf8.RuneCountInString(comp.reasoning)
	}
	if comp.errMsg != "" {
		return false, nil, comp.errMsg, finish, outChars
	}
	if strings.TrimSpace(comp.content) == "" {
		if comp.reasoning != "" || comp.finish == "length" || nvidiaIsMaintenance(comp.raw) {
			return false, nil, "NVIDIA 维护中：思考过长，仅返回思考过程或输出被截断，未给出最终正文", finish, outChars
		}
		return false, nil, "模型返回空正文", finish, outChars
	}
	obj, found := lastJSONObjectWith(comp.content)
	if !found {
		if nvidiaIsMaintenance(comp.content) {
			return false, nil, "NVIDIA 维护中：模型提示思考过长（" + shortText(comp.content, 120) + "）", finish, outChars
		}
		no := false
		return false, &no, nvidiaDeepErrorPrefix + "回复中没有找到要求的 JSON", finish, outChars
	}
	no := false
	contextOK = &no
	var gotNonce string
	if err := json.Unmarshal(obj["nonce"], &gotNonce); err != nil || gotNonce == "" {
		return false, contextOK, nvidiaDeepErrorPrefix + "JSON 中缺少 nonce", finish, outChars
	}
	if gotNonce != exp.nonce {
		return false, contextOK, nvidiaDeepErrorPrefix + "nonce 与本次测试不匹配（可能命中了缓存或返回了旧答案）", finish, outChars
	}
	gotKeyword := ""
	if raw, has := obj["keyword"]; !has || json.Unmarshal(raw, &gotKeyword) != nil || strings.TrimSpace(gotKeyword) == "" {
		return false, contextOK, nvidiaDeepErrorPrefix + "JSON 中缺少 keyword", finish, outChars
	}
	if !strings.EqualFold(strings.TrimSpace(gotKeyword), exp.keyword) {
		return false, contextOK, nvidiaDeepErrorPrefix + fmt.Sprintf("关键词不匹配（期望 %s，模型返回 %s）", exp.keyword, shortText(gotKeyword, 60)), finish, outChars
	}
	got, okInt := jsonInt64(obj["value"])
	if !okInt {
		return false, contextOK, nvidiaDeepErrorPrefix + "JSON 中的 value 不是整数", finish, outChars
	}
	if got != exp.want {
		return false, contextOK, nvidiaDeepErrorPrefix + fmt.Sprintf("期望 %d，模型返回 %d", exp.want, got), finish, outChars
	}
	yes := true
	return true, &yes, "", finish, outChars
}

// nvidiaDeepProtocolLabel is the protocol's name as the editor shows it
// (app.js PROTOS): the long test asks Chat Completions, shown as OpenAI.
func nvidiaDeepProtocolLabel(p Protocol) string {
	if p == Chat || p == "" {
		return "OpenAI"
	}
	return string(p)
}

// nvidiaDeepSummary is the result line of a long test that got a final
// reply (contextOK != nil):
//
//	magpie：<model>模型通过<协议>协议在<秒>秒内回复，上下文结果正确
//	magpie：<model>模型通过<协议>协议在<秒>秒内回复，上下文结果错误（<原因>）
func nvidiaDeepSummary(model string, proto Protocol, ms int64, contextOK bool, errText string) string {
	head := fmt.Sprintf("magpie：%s模型通过%s协议在%.1f秒内回复，", model, nvidiaDeepProtocolLabel(proto), float64(ms)/1000)
	if contextOK {
		return head + "上下文结果正确"
	}
	reason := strings.TrimPrefix(errText, nvidiaDeepErrorPrefix)
	if reason == "" {
		reason = "未得到正确推理结果"
	}
	return head + "上下文结果错误（" + reason + "）"
}

// nvidiaNormalTestHint inspects a short NVIDIA test's 2xx body: when the
// model gave no final content (only reasoning, or cut at its output
// limit), it suggests trying the long inference test.
func nvidiaNormalTestHint(body []byte, stream bool) string {
	comp := readNVIDIACompletion(bytes.NewReader(body), stream)
	if comp.errMsg != "" {
		return ""
	}
	if strings.TrimSpace(comp.content) == "" && (comp.reasoning != "" || comp.finish == "length") {
		return nvidiaShortHintKey
	}
	return ""
}
