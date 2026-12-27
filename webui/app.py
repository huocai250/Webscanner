"""
Web UI（Flask + SSE 实时进度）
Author: 火柴 | GitHub: huocai250

启动： python -m webscanner.webui.app        （或 python webui/app.py）
       然后浏览器打开 http://127.0.0.1:5000

依赖： pip install flask
说明： 仅供本地授权测试使用；界面上仍会要求你确认已获授权。
"""
import hmac
import os
import re
import sys
import json
import queue
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from flask import Flask, request, Response, jsonify
except ImportError:
    print("需要 Flask：pip install flask")
    sys.exit(1)

from core.config import ScanConfig
from core.engine import run_scan
from utils.report import save_html
from webui.results import (filter_findings, findings_facets, queue_view,
                           render_inline_preview, render_preview_page)
from webui.taskqueue import QueueFull, ScanQueue

app = Flask(__name__)

# scan_id -> {"q": Queue, "result": ScanResult|None, "done": bool, "touched": ts}
SCANS = {}

_SID_RE = re.compile(r"^[0-9a-f]{12}$")
SCAN_TTL = 3600        # 已完成扫描在内存里的保留秒数
MAX_SCANS = 200        # 兜底上限
MAX_URLS = 100000
MAX_RATE = 1000.0
REPORT_DIR = os.environ.get("WVS_REPORT_DIR", "webui_reports")

# 任务队列（E21）：限并发 + FIFO 排队，见 webui/taskqueue.py。
# WVS_MAX_CONCURRENT 同时运行的扫描数（默认 2），
# WVS_MAX_QUEUE 最多排队任务数（默认 20，满了 /scan 回 429）。
def _env_int(name, default, low, high):
    try:
        return max(low, min(int(os.environ.get(name, "") or default), high))
    except ValueError:
        return default


MAX_CONCURRENT = _env_int("WVS_MAX_CONCURRENT", 2, 1, 16)
MAX_QUEUE = _env_int("WVS_MAX_QUEUE", 20, 0, 500)
SCAN_QUEUE = ScanQueue(lambda job, report: _run_job(job, report),
                       max_concurrent=MAX_CONCURRENT, max_queue=MAX_QUEUE)


def _cleanup_scans():
    """回收过期 / 超量的扫描记录。

    旧实现 SCANS 只增不减，长期运行必然吃掉全部内存；顺带删掉对应的报告文件。
    """
    now = time.time()
    for sid in [s for s, v in SCANS.items()
                if v.get("done") and now - v.get("touched", now) > SCAN_TTL]:
        SCANS.pop(sid, None)
        _remove_report(sid)
    if len(SCANS) > MAX_SCANS:
        done = sorted((v.get("touched", 0), s) for s, v in SCANS.items() if v.get("done"))
        for _ts, sid in done[:len(SCANS) - MAX_SCANS]:
            SCANS.pop(sid, None)
            _remove_report(sid)


def _remove_report(sid):
    try:
        os.remove(os.path.join(REPORT_DIR, f"report_{sid}.html"))
    except OSError:
        pass


def _valid_sid(sid):
    """sid 必须是 12 位小写 hex，杜绝 report_<sid>.html 路径穿越。"""
    return bool(_SID_RE.match(sid or ""))


def _to_int(value, default, low, high=None):
    try:
        v = int(value)
        return max(low, v) if high is None else max(low, min(v, high))
    except (TypeError, ValueError):
        return default


def _to_float(value, default, low, high):
    try:
        return max(low, min(float(value), high))
    except (TypeError, ValueError):
        return default


def _token():
    return os.environ.get("WVS_TOKEN", "").strip()


def _auth_ok():
    """仅在设置了 WVS_TOKEN 时校验：支持 X-Auth-Token 头或 ?token= 查询参数。"""
    expected = _token()
    if not expected:
        return True
    given = request.headers.get("X-Auth-Token") or request.args.get("token") or ""
    return hmac.compare_digest(given, expected)


@app.before_request
def _guard():
    if not _auth_ok():
        return jsonify({"error": "未授权：缺少或错误的 WVS_TOKEN"}), 401
    return None

PAGE = """<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WebVulnScanner v12</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--mut:#8b949e;
--acc:#58a6ff;--crit:#f85149;--high:#ff7b72;--med:#d29922;--low:#3fb950;--info:#8b949e}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font-family:-apple-system,Segoe UI,Roboto,"PingFang SC","Microsoft YaHei",sans-serif}
.wrap{max-width:1000px;margin:0 auto;padding:24px}
h1{font-size:20px;margin:0 0 4px}.sub{color:var(--mut);font-size:13px;margin-bottom:20px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;
padding:18px;margin-bottom:16px}
label{display:block;font-size:12px;color:var(--mut);margin:8px 0 4px}
input[type=text]{width:100%;background:#0d1117;border:1px solid var(--border);
color:var(--fg);border-radius:6px;padding:9px 11px;font-size:14px}
.row{display:flex;gap:16px;flex-wrap:wrap}.row>div{flex:1;min-width:120px}
.opts{display:flex;gap:14px;flex-wrap:wrap;margin-top:10px;font-size:13px}
.opts label{display:flex;align-items:center;gap:6px;color:var(--fg);margin:0}
button{background:var(--acc);color:#04101f;border:0;border-radius:6px;
padding:10px 18px;font-size:14px;font-weight:600;cursor:pointer;margin-top:14px}
button:disabled{opacity:.5;cursor:not-allowed}
.bar{height:8px;background:#0d1117;border-radius:4px;overflow:hidden;margin:12px 0}
.bar>i{display:block;height:100%;width:0;background:var(--acc);transition:width .3s}
.status{font-size:13px;color:var(--mut)}
table{width:100%;border-collapse:collapse;margin-top:8px;font-size:13px}
th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--border);
vertical-align:top}th{color:var(--mut);font-weight:500}
.sev{font-weight:700;font-size:11px;padding:2px 7px;border-radius:20px}
.CRITICAL{color:var(--crit);border:1px solid var(--crit)}
.HIGH{color:var(--high);border:1px solid var(--high)}
.MEDIUM{color:var(--med);border:1px solid var(--med)}
.LOW{color:var(--low);border:1px solid var(--low)}
.INFO{color:var(--info);border:1px solid var(--info)}
.evi{color:var(--mut);font-family:ui-monospace,monospace;font-size:11px;word-break:break-all}
.warn{background:#3d2f14;border:1px solid #d29922;color:#e3b341;padding:10px 12px;
border-radius:6px;font-size:12px;margin-bottom:14px}
a{color:var(--acc)}
</style></head><body><div class="wrap">
<h1>🛡️ WebVulnScanner v12</h1>
<div class="sub">检测/评估型扫描器 + 自动化 PoC 验证 · 仅供授权渗透测试使用</div>
<div class="warn">⚠ 请确认你已获得目标系统的书面授权。未授权扫描属于违法行为。</div>
<div class="card">
  <label>目标 URL</label>
  <input type="text" id="target" placeholder="https://example.com">
  <div class="row">
    <div><label>线程</label><input type="text" id="threads" value="10"></div>
    <div><label>速率(req/s，0=不限)</label><input type="text" id="rate" value="0"></div>
    <div><label>最大爬取页面</label><input type="text" id="maxurls" value="50"></div>
  </div>
  <div class="opts">
    <label><input type="checkbox" id="passive"> 被动模式</label>
    <label><input type="checkbox" id="poc"> PoC 自动化验证</label>
    <label><input type="checkbox" id="pocall"> PoC 全库扫描</label>
    <label><input type="checkbox" id="authorized"> 我已获得授权</label>
  </div>
  <label>PoC 标签筛选（可选，逗号分隔，如 cve,rce）</label>
  <input type="text" id="poc_tags" placeholder="留空=内置应急集+指纹匹配">
  <button id="go" onclick="startScan()">开始扫描</button>
</div>
<div class="card" id="progress" style="display:none">
  <div class="status" id="status">准备中…</div>
  <div class="bar"><i id="fill"></i></div>
  <div id="summary" class="status"></div>
  <div id="report"></div>
  <div class="opts" id="filters" style="display:none">
    <label>等级 <select id="f_sev"><option value="">全部</option>
      <option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option>
      <option>LOW</option><option>INFO</option></select></label>
    <label>模块 <select id="f_mod"><option value="">全部</option></select></label>
    <label>关键字 <input type="text" id="f_q" style="width:160px"></label>
    <button style="margin-top:0" onclick="applyFilter()">筛选</button>
    <span class="status" id="f_count"></span>
  </div>
  <table id="tbl"><thead><tr><th>等级</th><th>类别</th><th>模块</th><th>问题</th><th>URL</th></tr>
  </thead><tbody id="rows"></tbody></table>
</div>
<div class="card">
  <div class="status" id="qsummary">任务队列：加载中…</div>
  <table><thead><tr><th>任务</th><th>目标</th><th>状态</th><th>进度</th><th></th></tr>
  </thead><tbody id="qrows"></tbody></table>
</div>
<script>
function esc(s){return (s||'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;',
'>':'&gt;','"':'&quot;'}[c]));}
const TOKEN=new URLSearchParams(location.search).get('token')||'';
function withTok(u){if(!TOKEN)return u;return u+(u.indexOf('?')>=0?'&':'?')+'token='+
  encodeURIComponent(TOKEN);}
function startScan(){
  const t=document.getElementById('target').value.trim();
  if(!t){alert('请输入目标 URL');return;}
  if(!document.getElementById('authorized').checked){alert('请先勾选“我已获得授权”');return;}
  document.getElementById('go').disabled=true;
  document.getElementById('progress').style.display='block';
  document.getElementById('rows').innerHTML='';
  document.getElementById('report').innerHTML='';
  fetch(withTok('/scan'),{method:'POST',
    headers:Object.assign({'Content-Type':'application/json'},
      TOKEN?{'X-Auth-Token':TOKEN}:{}),
    body:JSON.stringify({target:t,threads:+document.getElementById('threads').value,
    rate:+document.getElementById('rate').value,max_urls:+document.getElementById('maxurls').value,
    passive:document.getElementById('passive').checked,
    poc:document.getElementById('poc').checked,
    poc_all:document.getElementById('pocall').checked,
    poc_tags:document.getElementById('poc_tags').value.trim()})})
   .then(r=>r.json()).then(d=>{
     if(d.error){alert(d.error);document.getElementById('go').disabled=false;return;}
     document.getElementById('status').textContent=
       d.status==='queued'?('排队中（第 '+d.position+' 位）…'):'准备中…';
     currentId=d.id;listen(d.id);pollQueue();})
   .catch(e=>{alert('启动失败:'+e);document.getElementById('go').disabled=false;});
}
function listen(id){
  const es=new EventSource(withTok('/stream/'+id));
  es.onmessage=ev=>{
    const d=JSON.parse(ev.data);
    if(d.type==='progress'){
      document.getElementById('status').textContent=
        '['+d.done+'/'+d.total+'] '+d.module+' · 已发现 '+d.findings+' 项';
      document.getElementById('fill').style.width=(100*d.done/d.total)+'%';
    }else if(d.type==='done'){
      es.close();document.getElementById('go').disabled=false;pollQueue();
      document.getElementById('status').textContent=
        d.error?('扫描结束：'+d.error):'扫描完成';
      document.getElementById('fill').style.width='100%';
      render(d);
    }
  };
  es.onerror=()=>{es.close();document.getElementById('go').disabled=false;};
}
const QSTATE={queued:'排队中',running:'运行中',done:'完成',error:'出错',
  cancelled:'已取消'};
function pollQueue(){
  fetch(withTok('/queue'),{headers:TOKEN?{'X-Auth-Token':TOKEN}:{}})
   .then(r=>r.json()).then(d=>{
     const c=d.counts;
     document.getElementById('qsummary').textContent='任务队列：'+
       (d.summary||('运行 '+c.running+'/'+c.max_concurrent+' · 排队 '+
       c.queued+'/'+c.max_queue+' · 完成 '+c.done));
     const tb=document.getElementById('qrows');tb.innerHTML='';
     d.jobs.slice().reverse().slice(0,20).forEach(j=>{
       const tr=document.createElement('tr');
       const st=j.state_label||((QSTATE[j.status]||j.status)+
         (j.status==='queued'&&j.position?'（第 '+j.position+' 位）':''));
       const bar='<div class="bar" style="margin:4px 0;min-width:90px">'+
         '<i style="width:'+(j.progress_bar!=null?j.progress_bar:j.percent)+
         '%"></i></div>';
       const prog=(j.progress&&j.progress.total?
         j.progress.done+'/'+j.progress.total+' '+esc(j.progress.module||'')+
         '（'+j.percent+'%）':'-')+bar+
         '<span class="status">等待 '+(j.wait_seconds!=null?j.wait_seconds:'-')+
         's · 运行 '+(j.run_seconds!=null?j.run_seconds:'-')+'s</span>';
       tr.innerHTML='<td class="evi">'+esc(j.id)+'</td><td class="evi">'+
         esc(j.target)+'</td><td>'+esc(st)+'</td><td>'+prog+'</td>';
       const td=document.createElement('td');
       if(j.status==='queued'){
         const b=document.createElement('button');b.textContent='取消';
         b.style.marginTop='0';b.onclick=()=>cancelJob(j.id);
         td.appendChild(b);
       }
       tr.appendChild(td);tb.appendChild(tr);
     });
   }).catch(()=>{});
}
function cancelJob(id){
  fetch(withTok('/cancel/'+id),{method:'POST',
    headers:TOKEN?{'X-Auth-Token':TOKEN}:{}})
   .then(r=>r.json()).then(()=>pollQueue()).catch(()=>{});
}
pollQueue();setInterval(pollQueue,2000);
let currentId='';
function renderRows(findings){
  const rows=document.getElementById('rows');rows.innerHTML='';
  findings.forEach(f=>{
    const tr=document.createElement('tr');
    tr.innerHTML='<td><span class="sev '+f.severity+'">'+f.severity+'</span></td>'+
      '<td>'+esc(f.category)+'</td><td>'+esc(f.module||'')+'</td><td>'+esc(f.detail)+
      (f.evidence?'<div class="evi">'+esc(f.evidence)+'</div>':'')+'</td>'+
      '<td class="evi">'+esc(f.url)+'</td>';
    rows.appendChild(tr);
  });
}
function applyFilter(){
  if(!currentId)return;
  const p=new URLSearchParams();
  const sev=document.getElementById('f_sev').value;
  const mod=document.getElementById('f_mod').value;
  const q=document.getElementById('f_q').value.trim();
  if(sev)p.set('severity',sev);
  if(mod)p.set('module',mod);
  if(q)p.set('q',q);
  fetch(withTok('/results/'+currentId+(p.toString()?'?'+p.toString():'')),{
    headers:TOKEN?{'X-Auth-Token':TOKEN}:{}})
   .then(r=>r.json()).then(d=>{
     if(d.error){alert(d.error);return;}
     renderRows(d.findings);
     document.getElementById('f_count').textContent=
       '筛选后 '+d.total+' / 共 '+d.total_findings+' 项';
     const sel=document.getElementById('f_mod');
     if(sel.options.length<=1&&d.facets){
       Object.keys(d.facets.module).sort().forEach(m=>{
         const o=document.createElement('option');o.value=m;
         o.textContent=m+' ('+d.facets.module[m]+')';sel.appendChild(o);});
     }
   }).catch(e=>alert('筛选失败:'+e));
}
function render(d){
  document.getElementById('summary').innerHTML='风险评分 <b>'+d.score+'/100</b> ['+d.grade+
    '] · 发现 '+d.total_findings+' 项 · 耗时 '+d.elapsed+' · 请求 '+d.requests;
  let links='';
  if(d.preview_url){links+='📄 <a href="'+esc(withTok(d.preview_url))+
    '" target="_blank">报告内嵌预览</a> ';}
  if(d.report_url){links+='<a href="'+esc(withTok(d.report_url))+
    '" target="_blank">查看完整 HTML 报告</a>';}
  document.getElementById('report').innerHTML=links?'<p>'+links+'</p>':'';
  document.getElementById('filters').style.display='flex';
  renderRows(d.findings);
  applyFilter();   // 拉 /results 补模块列与筛选项（失败则保留 SSE 结果）
}
</script></div></body></html>"""


@app.route("/")
def index():
    return PAGE


@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json(force=True)
    target = (data.get("target") or "").strip()
    if not target:
        return jsonify({"error": "缺少目标"}), 400

    _cleanup_scans()
    cfg = ScanConfig(
        target=target,
        threads=_to_int(data.get("threads"), 10, 1),  # 线程无上限
        rate=_to_float(data.get("rate"), 0.0, 0.0, MAX_RATE),
        max_urls=_to_int(data.get("max_urls"), 50, 1, MAX_URLS),
        passive=bool(data.get("passive", False)),
        poc_all=bool(data.get("poc_all", False)),
        poc_tags=[data.get("poc_tags", "")] if data.get("poc_tags") else [],
        skip={"subdomain"},   # Web UI 默认跳过子域名枚举（耗时）
    )
    if not data.get("poc"):
        cfg.skip.add("poc")     # 未勾选 PoC 验证时跳过该模块
    sid = uuid.uuid4().hex[:12]
    q = queue.Queue()
    SCANS[sid] = {"q": q, "result": None, "done": False, "touched": time.time()}
    try:
        job = SCAN_QUEUE.submit({"target": target, "cfg": cfg}, job_id=sid)
    except QueueFull as e:
        SCANS.pop(sid, None)
        return jsonify({"error": str(e)}), 429
    snap = SCAN_QUEUE.get(sid) or {}
    return jsonify({"id": sid, "status": job.status,
                    "position": snap.get("position")})


def _run_job(job, report):
    """队列 worker 实际执行一个扫描任务（原 /scan 的 worker 逻辑）。

    progress 同时喂给队列（/queue 看进度）与 SSE 队列（页面实时进度）。
    """
    sid = job.id
    cfg = job.payload["cfg"]
    entry = SCANS.get(sid)
    if entry is None:
        return
    q = entry["q"]

    def progress(cn, done, total, findings):
        entry["touched"] = time.time()
        event = {"type": "progress", "module": cn, "done": done,
                 "total": total, "findings": findings}
        report(event)
        q.put(event)

    try:
        res = run_scan(cfg, progress=progress, verbose=False)
        entry["result"] = res
        report_url = None
        try:
            os.makedirs(REPORT_DIR, exist_ok=True)
            path = os.path.join(REPORT_DIR, f"report_{sid}.html")
            save_html(res, path)
            report_url = "/report/" + sid
        except Exception:
            pass
        q.put({"type": "done", "score": res.risk_score(),
               "grade": res.risk_grade(), "elapsed": res.elapsed(),
               "requests": res.request_count,
               "total_findings": len(res.findings),
               "report_url": report_url,
               "preview_url": "/preview/" + sid,
               "results_url": "/results/" + sid,
               "findings": [f.to_dict() for f in res.findings]})
    except Exception as e:
        q.put({"type": "done", "score": 0, "grade": "错误",
               "elapsed": "-", "requests": 0, "total_findings": 0,
               "report_url": None, "findings": [],
               "error": str(e)})
        raise
    finally:
        entry["done"] = True
        entry["touched"] = time.time()
        q.put(None)


@app.route("/queue")
def queue_status():
    """任务队列全景：计数 + 每个任务的状态/排队位置/进度/等待与运行耗时。

    兼容旧结构 {counts, jobs}，jobs 每项多 state_label/ahead/
    wait_seconds/run_seconds/progress_bar，顶层多 summary 文案。
    """
    return jsonify(queue_view(SCAN_QUEUE.counts(), SCAN_QUEUE.snapshot()))


@app.route("/results/<sid>")
@app.route("/api/results/<sid>")
def scan_results(sid):
    """结果筛选 API：?severity=HIGH,CRITICAL&module=sqli,xss&category=
    &confidence=确认&min_severity=medium&q=关键字&limit=50&offset=0

    任务排队/运行中时 findings 为空、done=false（可轮询）；
    未知任务 404，非法 severity 400。
    """
    if not _valid_sid(sid):
        return jsonify({"error": "任务不存在"}), 404
    entry = SCANS.get(sid)
    snap = SCAN_QUEUE.get(sid)
    if entry is None and snap is None:
        return jsonify({"error": "任务不存在"}), 404
    result = entry.get("result") if entry else None
    findings = [f.to_dict() for f in result.findings] if result else []
    limit = request.args.get("limit")
    try:
        page, total = filter_findings(
            findings,
            severity=request.args.get("severity"),
            module=request.args.get("module"),
            category=request.args.get("category"),
            confidence=request.args.get("confidence"),
            min_severity=request.args.get("min_severity"),
            query=request.args.get("q"),
            limit=_to_int(limit, 0, 0, 100000) if limit is not None else None,
            offset=_to_int(request.args.get("offset"), 0, 0, 1000000))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({
        "id": sid,
        "status": (snap or {}).get(
            "status", "done" if entry and entry.get("done") else "unknown"),
        "done": bool(entry and entry.get("done")),
        "target": getattr(result, "target", (snap or {}).get("target", "")),
        "total": total, "total_findings": len(findings),
        "findings": page, "facets": findings_facets(findings),
        "preview_url": "/preview/" + sid,
        "report_url": "/report/" + sid,
    })


@app.route("/status/<sid>")
def job_status(sid):
    if not _valid_sid(sid):
        return jsonify({"error": "任务不存在"}), 404
    snap = SCAN_QUEUE.get(sid)
    if snap is None:
        return jsonify({"error": "任务不存在"}), 404
    return jsonify(snap)


@app.route("/cancel/<sid>", methods=["POST"])
def cancel_job(sid):
    """取消排队中的任务；运行中不强杀（409）。"""
    if not _valid_sid(sid) or SCAN_QUEUE.get(sid) is None:
        return jsonify({"error": "任务不存在"}), 404
    if not SCAN_QUEUE.cancel(sid):
        return jsonify({"error": "任务不在排队中，无法取消",
                        "status": SCAN_QUEUE.get(sid)["status"]}), 409
    entry = SCANS.get(sid)
    if entry is not None:
        entry["done"] = True
        entry["touched"] = time.time()
        entry["q"].put({"type": "done", "score": 0, "grade": "已取消",
                        "elapsed": "-", "requests": 0, "total_findings": 0,
                        "report_url": None, "findings": [],
                        "error": "排队任务已取消"})
        entry["q"].put(None)
    return jsonify({"id": sid, "status": "cancelled"})


@app.route("/stream/<sid>")
def stream(sid):
    if not _valid_sid(sid) or sid not in SCANS:
        return "not found", 404
    q = SCANS[sid]["q"]

    def gen():
        while True:
            item = q.get()
            if item is None:
                break
            yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
    return Response(gen(), mimetype="text/event-stream")


@app.route("/report/<sid>")
def report(sid):
    if not _valid_sid(sid):
        return "报告不存在", 404
    path = os.path.join(REPORT_DIR, f"report_{sid}.html")
    if not os.path.exists(path):
        return "报告不存在", 404
    with open(path, encoding="utf-8") as f:
        return f.read()


@app.route("/preview/<sid>")
@app.route("/report/<sid>/preview")
def report_preview(sid):
    """HTML 报告内嵌预览：工具栏 + iframe(sandbox) 内嵌 /report/<sid>。

    报告文件不存在但内存里有结果时，退化为 findings 内嵌表格预览；
    两者皆无（未完成/已过期/不存在）回 404。
    """
    if not _valid_sid(sid):
        return "报告不存在", 404
    entry = SCANS.get(sid)
    result = entry.get("result") if entry else None
    path = os.path.join(REPORT_DIR, f"report_{sid}.html")
    if os.path.exists(path):
        report_url = "/report/" + sid
        token = request.args.get("token") or ""
        if token:      # 已通过 _guard 校验，透传给 iframe 内的报告请求
            from urllib.parse import quote
            report_url += "?token=" + quote(token, safe="")
        total = len(result.findings) if result else None
        return render_preview_page(sid, report_url, total)
    if result is not None:
        page, _total = filter_findings(
            [f.to_dict() for f in result.findings])
        return render_inline_preview(sid, page,
                                     target=getattr(result, "target", ""))
    return "报告不存在（任务未完成或已过期）", 404


def main():
    host = os.environ.get("WVS_HOST", "127.0.0.1")
    port = _to_int(os.environ.get("WVS_PORT"), 5000, 1, 65535)
    token = _token()
    print(f"[*] WebVulnScanner Web UI -> http://{host}:{port}")
    if token:
        print("[*] 已启用 WVS_TOKEN 鉴权，访问地址需带参数：?token=<你的令牌>")
    else:
        print("[*] 未设置 WVS_TOKEN：请勿将本界面暴露到非可信网络（无鉴权）")
    app.run(host=host, port=port, threaded=True)


if __name__ == "__main__":
    main()
