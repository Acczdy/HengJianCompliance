#!/usr/bin/env python3
"""A tiny OpenAI-compatible mock LLM for local development and end-to-end tests.

It supports:
- POST /v1/chat/completions (streaming and non-streaming)
- standard extraction JSON, assessment record JSON, connectivity ping
- simple skill / MCP / tool-calling scenarios for agent testing
- asset ledger and remote check tools (list_assets, run_asset_assessment, etc.)
"""
import json
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "0.0.0.0"
PORT = 18080

EXTRACT_INDICATORS = [
    {
        "clause": "5.1",
        "title": "数据分类分级",
        "requirement": "应建立数据分类分级管理制度，明确数据分类分级的方法、流程和审批机制，形成数据分类分级清单。",
        "test_method": "文档查验、人员访谈",
        "evidence_required": "数据分类分级管理制度、数据分类分级清单、审批记录",
        "category": "数据安全管理",
        "level": "",
        "notes": "",
    },
    {
        "clause": "5.2",
        "title": "访问控制",
        "requirement": "应对重要数据和敏感个人信息实施最小化访问控制，明确权限审批、变更和回收流程。",
        "test_method": "文档查验、配置核查",
        "evidence_required": "权限管理制度、权限审批记录、账号权限配置清单",
        "category": "数据安全技术",
        "level": "",
        "notes": "",
    },
    {
        "clause": "5.3",
        "title": "日志审计",
        "requirement": "应记录数据访问、导出、共享等操作日志，日志保存期限不少于六个月，并定期开展审计。",
        "test_method": "配置核查、日志抽查",
        "evidence_required": "日志审计制度、日志配置截图、审计记录",
        "category": "数据安全技术",
        "level": "",
        "notes": "",
    },
]


def content_text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict):
                parts.append(str(item.get("text", "")))
            else:
                parts.append(str(item))
        return "\n".join(parts)
    return str(content or "")


def build_assessment(user_prompt):
    m = re.search(r"\[E1\] 文件：(.*?)；位置：片段#(\d+)\n(.*?)(?:\n---|\n\[E2\])", user_prompt, re.S)
    if not m:
        return {
            "conclusion": "不符合",
            "risk_level": "中",
            "confidence": 0.4,
            "analysis": "未检索到可引用的证据片段。",
            "evidence": [],
            "gaps": ["未提供相关制度或执行记录"],
            "recommendations": ["补充相关制度和执行记录"],
            "record": "### 测评记录\n未见相关材料，判定为不符合。",
        }
    doc, chunk, snippet = m.group(1).strip(), m.group(2).strip(), m.group(3).strip()
    quote = snippet[:120].replace("\n", " ")
    satisfied = ("已建立" in snippet) or ("已制定" in snippet)
    conclusion = "符合" if satisfied else "部分符合"
    gaps = [] if satisfied else ["材料中仅有原则性要求，缺少执行记录或覆盖范围说明"]
    recs = ["持续更新制度并保留年度复核记录"] if satisfied else ["补充权限审批记录、执行记录和覆盖范围说明"]
    analysis = f"《{doc}》片段#{chunk}显示：{quote}。该材料对指标要求形成了{'完整' if satisfied else '部分'}支撑。"
    return {
        "conclusion": conclusion,
        "risk_level": "低" if satisfied else "中",
        "confidence": 0.88 if satisfied else 0.66,
        "analysis": analysis,
        "evidence": [
            {
                "ref": "E1",
                "source": doc,
                "location": f"片段#{chunk}",
                "quote": quote,
                "supports": "制度要求与执行机制",
            }
        ],
        "gaps": gaps,
        "recommendations": recs,
        "record": f"""### 一、测评指标
{('条款 ' + re.search(r'【条款号】(.*)', user_prompt).group(1).strip()) if re.search(r'【条款号】(.*)', user_prompt) else ''}

### 二、测评方法
文档查验、材料核对。

### 三、测评内容与证据
查阅《{doc}》片段#{chunk}，原文摘录：{quote}。

### 四、测评结论
{conclusion}。

### 五、存在问题
{'；'.join(gaps) if gaps else '未发现明显问题。'}

### 六、整改建议
{'；'.join(recs)}""",
    }


def mock_text_for_chat(user_text, has_tool_result, last_tool_content):
    if has_tool_result:
        if "Saved memory" in last_tool_content:
            return "已记录到长期记忆，后续会话会自动召回这条信息。"
        if "report_id" in last_tool_content:
            return "整体报告已生成并保存。可在“报告”页面查看、编辑内容，并导出 Markdown 或 HTML/打印。"
        if '"run_id"' in last_tool_content and '"sanitized"' in last_tool_content:
            return f"远程只读核查已完成并入库为证据材料：{last_tool_content.strip()[:400]}"
        if '"assessment_status"' in last_tool_content and '"assets"' in last_tool_content:
            return f"已查询资产台账：{last_tool_content.strip()[:300]}"
        if '"standard_hint"' in last_tool_content and '"checks"' in last_tool_content:
            return f"已获取远程核查检查项清单：{last_tool_content.strip()[:300]}" 
        if "succeeded" in last_tool_content and "records" in last_tool_content:
            return "批量生成已完成并保存到测评记录库。请到“测评记录”页面查看各指标结论、证据引用与整改建议。"
        if "record_id" in last_tool_content:
            return f"已生成并保存测评记录：{last_tool_content.strip()[:300]}"
        if "# 测评记录" in last_tool_content:
            return "已获取测评记录模板，包含基本信息、测评指标与要求、测评方法、测评内容与证据、测评结论、存在问题、整改建议、证据索引八个部分。"
        if "data-security-assessment" in last_tool_content:
            return "已通过 Skill 工具加载 data-security-assessment 技能。接下来将按“明确对象 → 检索证据 → 逐项判定 → 复核记录”的流程开展测评。"
        if "standards" in last_tool_content or "标准" in last_tool_content:
            return f"工具返回结果：{last_tool_content.strip()[:240]}\n\n以上是当前标准库信息，可以继续选择标准并生成测评记录。"
        if "get_current_time" in last_tool_content or (len(last_tool_content.strip()) < 80 and re.search(r"\d{4}-\d{2}-\d{2}", last_tool_content)):
            return f"通过 MCP 工具获取到服务器时间：{last_tool_content.strip()[:120]}。MCP 调用链路正常。"
        return f"工具执行完成：{last_tool_content.strip()[:240]}"
    if "MCP" in user_text or "mcp" in user_text:
        return "正在调用 MCP 工具验证连接…"
    if "Skill" in user_text or "技能" in user_text:
        return "正在加载测评流程技能…"
    if "标准" in user_text or "工具" in user_text:
        return "正在查询标准库…"
    return "这是模拟模型的回复：我已收到你的请求。请在“模型配置”中接入真实大模型以获得完整能力。"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print("[mock-llm]", fmt % args, flush=True)

    def send_json(self, obj, status=200):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception as e:
            self.send_json({"error": {"message": f"bad json: {e}"}}, 400)
            return
        if self.path.rstrip("/").endswith("/chat/completions"):
            self.handle_chat(body)
        else:
            self.send_json({"error": {"message": "not found: " + self.path}}, 404)

    def handle_chat(self, body):
        messages = body.get("messages", [])
        system = ""
        user_text = ""
        last_user_idx = -1
        for i, m in enumerate(messages):
            role = m.get("role")
            c = content_text(m.get("content"))
            if role == "system":
                system += c + "\n"
            elif role == "user":
                user_text = c
                last_user_idx = i
        has_tool_result = False
        last_tool_content = ""
        for m in messages[last_user_idx + 1:]:
            if m.get("role") == "tool":
                has_tool_result = True
                last_tool_content = content_text(m.get("content"))
        tools = body.get("tools", []) or []
        tool_names = []
        for t in tools:
            fn = t.get("function") or {}
            if fn.get("name"):
                tool_names.append(fn["name"])

        stream = bool(body.get("stream"))
        if tool_names:
            print("[mock-llm] user=", user_text[:50].replace("\n", " "), "| tools=", len(tool_names), "| has_tool_result=", has_tool_result, flush=True)
        model = body.get("model", "mock-model")

        if not stream:
            text = self.non_stream_text(system, user_text)
            self.send_json({
                "id": "chatcmpl-mock",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": model,
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": "stop",
                }],
                "usage": {"prompt_tokens": 120, "completion_tokens": 80, "total_tokens": 200},
            })
            return

        plan = None
        if not has_tool_result:
            if ("MCP" in user_text or "mcp" in user_text) and any(n.endswith("get_current_time") for n in tool_names):
                plan = (next(n for n in tool_names if n.endswith("get_current_time")), {})
            elif ("Skill" in user_text or "技能" in user_text) and "Skill" in tool_names:
                plan = ("Skill", {"name": "data-security-assessment"})
            elif ("资产台账" in user_text or "查看资产" in user_text or "list_assets" in user_text) and "list_assets" in tool_names:
                mp = re.search(r"project_id=([A-Za-z0-9_-]+)", user_text)
                plan = ("list_assets", {"project_id": mp.group(1)} if mp else {})
            elif "远程核查" in user_text and "run_asset_assessment" in tool_names:
                ma = re.search(r"asset_id=([A-Za-z0-9_-]+)", user_text)
                if ma:
                    plan = ("run_asset_assessment", {"asset_id": ma.group(1)})
            elif ("只读核查" in user_text or "远程测评" in user_text) and "run_asset_assessment" in tool_names:
                ma = re.search(r"asset_id=([A-Za-z0-9_-]+)", user_text)
                if ma:
                    plan = ("run_asset_assessment", {"asset_id": ma.group(1)})
            elif ("检查项" in user_text or "check-catalog" in user_text) and "get_asset_check_catalog" in tool_names:
                plan = ("get_asset_check_catalog", {})
            elif ("核查记录" in user_text or "asset_runs" in user_text) and "list_asset_runs" in tool_names:
                plan = ("list_asset_runs", {})
            elif ("标准" in user_text or "工具" in user_text) and "list_standards" in tool_names:
                plan = ("list_standards", {})
            elif "记住" in user_text and "RecordMemory" in tool_names:
                plan = ("RecordMemory", {"name": "用户偏好-" + str(int(time.time())), "description": "用户要求记住的信息", "type": "user", "content": user_text})
            elif ("整体报告" in user_text or "generate_project_report" in user_text) and "generate_project_report" in tool_names:
                plan = ("generate_project_report", {})
            elif ("报告模板" in user_text) and "list_report_templates" in tool_names:
                plan = ("list_report_templates", {})
            elif ("模板" in user_text) and "get_assessment_template" in tool_names:
                plan = ("get_assessment_template", {})
            elif ("资产台账" in user_text or "查看资产" in user_text or "list_assets" in user_text) and "list_assets" in tool_names:
                mp = re.search(r"project_id=([A-Za-z0-9_-]+)", user_text)
                plan = ("list_assets", {"project_id": mp.group(1)} if mp else {})
            elif ("检查项" in user_text or "check-catalog" in user_text) and "get_asset_check_catalog" in tool_names:
                plan = ("get_asset_check_catalog", {})
            elif ("核查记录" in user_text or "asset_runs" in user_text) and "list_asset_runs" in tool_names:
                plan = ("list_asset_runs", {})
            elif ("生成全部" in user_text or "批量" in user_text or "generate_standard_records" in user_text) and "generate_standard_records" in tool_names:
                ms = re.search(r"standard_id=([A-Za-z0-9_-]+)", user_text)
                mi = re.search(r"indicator_ids=([A-Za-z0-9_,-]+)", user_text)
                if ms:
                    args = {"standard_id": ms.group(1)}
                    if mi:
                        args["indicator_ids"] = [x.strip() for x in mi.group(1).split(",") if x.strip()]
                    plan = ("generate_standard_records", args)
            elif "生成记录" in user_text and "generate_assessment_record" in tool_names:
                ms = re.search(r"standard_id=([A-Za-z0-9_-]+)", user_text)
                mi = re.search(r"indicator_id=([A-Za-z0-9_-]+)", user_text)
                if ms and mi:
                    plan = ("generate_assessment_record", {"standard_id": ms.group(1), "indicator_id": mi.group(1)})
        if plan:
            self.stream_tool_call(plan[0], plan[1], model)
            return
        text = mock_text_for_chat(user_text, has_tool_result, last_tool_content)
        self.stream_text(text, model)

    def non_stream_text(self, system, user):
        if "标准解析专家" in system:
            return json.dumps(EXTRACT_INDICATORS, ensure_ascii=False)
        if "资深的数据安全" in system or "测评师" in system:
            return json.dumps(build_assessment(user), ensure_ascii=False)
        if "connectivity test" in system.lower():
            return "OK"
        return "模拟模型已收到请求。"

    def write_stream(self, frames):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        for frame in frames:
            if isinstance(frame, str):
                line = frame
            else:
                line = "data: " + json.dumps(frame, ensure_ascii=False)
            self.wfile.write((line + "\n\n").encode("utf-8"))
            self.wfile.flush()
            time.sleep(0.03)

    def stream_text(self, text, model):
        frames = []
        chunk_size = 18
        pieces = [text[i:i + chunk_size] for i in range(0, len(text), chunk_size)] or [""]
        for i, piece in enumerate(pieces):
            frames.append({
                "id": "chatcmpl-mock",
                "object": "chat.completion.chunk",
                "created": int(time.time()),
                "model": model,
                "choices": [{
                    "index": 0,
                    "delta": {"role": "assistant", "content": piece} if i == 0 else {"content": piece},
                    "finish_reason": None,
                }],
            })
        frames.append({
            "id": "chatcmpl-mock", "object": "chat.completion.chunk", "created": int(time.time()), "model": model,
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
        })
        frames.append({
            "id": "chatcmpl-mock", "object": "chat.completion.chunk", "created": int(time.time()), "model": model,
            "choices": [],
            "usage": {"prompt_tokens": 150, "completion_tokens": 60, "total_tokens": 210},
        })
        frames.append("data: [DONE]")
        self.write_stream(frames)

    def stream_tool_call(self, name, args, model):
        args_json = json.dumps(args, ensure_ascii=False)
        frames = [
            {
                "id": "chatcmpl-mock", "object": "chat.completion.chunk", "created": int(time.time()), "model": model,
                "choices": [{
                    "index": 0,
                    "delta": {
                        "role": "assistant",
                        "tool_calls": [{
                            "index": 0, "id": "call_mock_1", "type": "function",
                            "function": {"name": name, "arguments": ""},
                        }],
                    },
                    "finish_reason": None,
                }],
            },
            {
                "id": "chatcmpl-mock", "object": "chat.completion.chunk", "created": int(time.time()), "model": model,
                "choices": [{
                    "index": 0,
                    "delta": {"tool_calls": [{"index": 0, "function": {"arguments": args_json}}]},
                    "finish_reason": None,
                }],
            },
            {
                "id": "chatcmpl-mock", "object": "chat.completion.chunk", "created": int(time.time()), "model": model,
                "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
            },
            "data: [DONE]",
        ]
        self.write_stream(frames)


if __name__ == "__main__":
    print(f"mock LLM listening on http://{HOST}:{PORT}/v1", flush=True)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
