"""
零依赖 PDF 生成器（纯标准库，字体子集嵌入为可选增强）
Author: 火柴 | GitHub: huocai250

不引入 reportlab/fpdf：手写 PDF 1.4 对象流。中文渲染两条路线：

1. 优先：本机装有 fontTools 且能找到中文字体时，把用到的字形
   子集化嵌入 PDF（CIDFontType2 + Identity-H + ToUnicode），
   任何阅读器都能打开、文本可复制提取，文件只多几十 KB。
   字体查找顺序：环境变量 WVS_PDF_FONT → Windows 微软雅黑/黑体 →
   macOS 苹方 → Linux Noto Sans CJK / 文泉驿。
2. 回退：引用 Adobe 亚洲字体包 STSong-Light + UniGB-UCS2-H
   （Acrobat / Chrome 可渲染，无需本机字体）。

只做报告需要的排版原语：标题/段落自动换行、分页、页脚页码、
彩色小标题与分隔线。版面 A4，边距 48pt。
"""
import os
import unicodedata

PAGE_W, PAGE_H = 595.28, 841.89          # A4 (pt)
MARGIN = 48
CONTENT_W = PAGE_W - 2 * MARGIN

_FONT_CANDIDATES = [
    # Windows
    r"C:\Windows\Fonts\msyh.ttc", r"C:\Windows\Fonts\msyh.ttf",
    r"C:\Windows\Fonts\simhei.ttf", r"C:\Windows\Fonts\simsun.ttc",
    # macOS
    "/System/Library/Fonts/PingFang.ttc",
    "/System/Library/Fonts/STHeiti Medium.ttc",
    # Linux
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
    "/usr/share/fonts/truetype/arphic/uming.ttc",
]


def _char_width(ch: str, size: float) -> float:
    """估算字符宽度：CJK/全角 = 1em，其余 ≈ 0.55em。"""
    if unicodedata.east_asian_width(ch) in ("W", "F"):
        return size
    return size * 0.55


def _wrap(text: str, size: float, width: float = CONTENT_W) -> list:
    """按估算宽度折行（保留显式换行）。"""
    lines = []
    for para in str(text).split("\n"):
        if not para:
            lines.append("")
            continue
        cur, cur_w = "", 0.0
        for ch in para:
            w = _char_width(ch, size)
            if cur and cur_w + w > width:
                lines.append(cur)
                cur, cur_w = ch, w
            else:
                cur += ch
                cur_w += w
        lines.append(cur)
    return lines


def _find_cjk_font():
    env = os.environ.get("WVS_PDF_FONT")
    if env and os.path.isfile(env):
        return env
    for path in _FONT_CANDIDATES:
        if os.path.isfile(path):
            return path
    return None


def _subset_font(path: str, chars: set):
    """子集化字体，返回 (ttf_bytes, {char: gid}, {gid: width1000})。

    失败返回 None（调用方回退 STSong 引用路线）。
    """
    try:
        import io
        from fontTools import subset
        from fontTools.ttLib import TTCollection, TTFont
        if path.lower().endswith(".ttc"):
            collection = TTCollection(path)
            # 优先选含简体中文（name 含 SC）的字体面
            font = collection.fonts[0]
            for cand in collection.fonts:
                name = cand["name"].getDebugName(4) or ""
                if " SC" in name or "Simplified" in name:
                    font = cand
                    break
        else:
            font = TTFont(path)
        opts = subset.Options()
        opts.layout_features = []
        opts.name_IDs = []
        subsetter = subset.Subsetter(options=opts)
        subsetter.populate(text="".join(sorted(chars)))
        subsetter.subset(font)
        cmap = font.getBestCmap() or {}
        upem = font["head"].unitsPerEm or 1000
        hmtx = font["hmtx"]
        char_gid, gid_width = {}, {}
        for ch in chars:
            gname = cmap.get(ord(ch))
            if gname is None:
                continue
            gid = font.getGlyphID(gname)
            char_gid[ch] = gid
            gid_width[gid] = int(round(hmtx[gname][0] * 1000 / upem))
        if not char_gid:
            return None
        buf = io.BytesIO()
        font.save(buf)
        # CFF 轮廓（Noto CJK 等）须声明 CIDFontType0+FontFile3，
        # TrueType glyf 轮廓（微软雅黑/黑体等）声明 CIDFontType2+FontFile2
        flavor = "cff" if "CFF " in font else "glyf"
        return buf.getvalue(), char_gid, gid_width, flavor
    except Exception:                            # noqa: BLE001
        return None


class PdfDoc:
    """流式排版：add_* 往当前页写，写满自动分页，save() 落盘。"""

    def __init__(self, title: str = "", footer: str = ""):
        self.title = title
        self.footer = footer
        self._pages = []                 # 每页的内容流命令列表
        self._used_chars = set(title) | set(footer)
        self._y = 0.0
        self._new_page()

    # ---- 排版原语 ----------------------------------------------------
    def _new_page(self):
        self._pages.append([])
        self._y = PAGE_H - MARGIN

    def _ensure(self, height: float):
        if self._y - height < MARGIN + 18:      # 给页脚留位
            self._new_page()

    def _text(self, x, y, text, size, color=(0.1, 0.1, 0.1)):
        self._used_chars.update(text)
        r, g, b = color
        # 文本先以占位符存入，输出时按字体路线编码（CID 或 UCS2）
        self._pages[-1].append(
            ("text", x, y, text, size, (r, g, b)))

    def spacer(self, height=8):
        self._y -= height

    def heading(self, text, size=16, color=(0.05, 0.25, 0.55), space_before=14):
        self.spacer(space_before)
        for line in _wrap(text, size):
            self._ensure(size * 1.5)
            self._y -= size * 1.25
            self._text(MARGIN, self._y, line, size, color)
        self.spacer(4)

    def paragraph(self, text, size=10.5, color=(0.15, 0.15, 0.15),
                  indent=0, leading=1.45):
        width = CONTENT_W - indent
        for line in _wrap(text, size, width):
            self._ensure(size * leading)
            self._y -= size * leading
            if line:
                self._text(MARGIN + indent, self._y, line, size, color)

    def rule(self, color=(0.8, 0.83, 0.88)):
        self._ensure(10)
        self._y -= 6
        r, g, b = color
        self._pages[-1].append(
            ("raw", f"{r:.3f} {g:.3f} {b:.3f} RG 0.8 w "
                    f"{MARGIN:.1f} {self._y:.1f} m "
                    f"{PAGE_W - MARGIN:.1f} {self._y:.1f} l S"))
        self.spacer(6)

    def page_break(self):
        self._new_page()

    # ---- 输出 --------------------------------------------------------
    def _footer_text(self, page_no, total):
        label = f"{self.footer}  ·  第 {page_no} / {total} 页" if self.footer \
            else f"第 {page_no} / {total} 页"
        self._used_chars.update(label)
        return label

    def to_bytes(self) -> bytes:
        total = len(self._pages)
        # 页脚先生成，确保其字符进入子集
        footers = [self._footer_text(i + 1, total) for i in range(total)]

        font_path = _find_cjk_font()
        embedded = _subset_font(font_path, self._used_chars) if font_path else None

        if embedded:
            _, char_gid, _, _flavor = embedded

            def encode(text):
                return "<" + "".join(
                    f"{char_gid.get(ch, 0):04X}" for ch in text) + ">"
        else:
            def encode(text):
                return "<" + text.encode("utf-16-be", "replace").hex().upper() + ">"

        def render(cmds):
            out = []
            for cmd in cmds:
                if cmd[0] == "raw":
                    out.append(cmd[1])
                else:
                    _, x, y, text, size, (r, g, b) = cmd
                    out.append(f"BT /F1 {size:.1f} Tf {r:.3f} {g:.3f} {b:.3f} rg "
                               f"{x:.1f} {y:.1f} Td {encode(text)} Tj ET")
            return out

        # 对象编号：1=Catalog 2=Pages 3=Type0 4=CIDFont 5=Descriptor
        # 嵌入路线另加 6=FontFile2 7=ToUnicode；页面/内容流随后交替
        base = 8 if embedded else 6
        page_ids = [base + 2 * i for i in range(total)]
        content_ids = [base + 2 * i + 1 for i in range(total)]
        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        bodies = {
            1: b"<< /Type /Catalog /Pages 2 0 R >>",
            2: f"<< /Type /Pages /Kids [{kids}] /Count {total} >>".encode(),
        }
        if embedded:
            font_bytes, char_gid, gid_width, flavor = embedded
            cid_subtype = "CIDFontType0" if flavor == "cff" else "CIDFontType2"
            fontfile_key = "FontFile3" if flavor == "cff" else "FontFile2"
            widths = " ".join(f"{gid} [{w}]"
                              for gid, w in sorted(gid_width.items()))
            bodies[3] = (b"<< /Type /Font /Subtype /Type0 /BaseFont /WVS-CJK "
                         b"/Encoding /Identity-H /DescendantFonts [4 0 R] "
                         b"/ToUnicode 7 0 R >>")
            bodies[4] = (f"<< /Type /Font /Subtype /{cid_subtype} "
                         f"/BaseFont /WVS-CJK /CIDSystemInfo "
                         f"<< /Registry (Adobe) /Ordering (Identity) "
                         f"/Supplement 0 >> /FontDescriptor 5 0 R "
                         f"/DW 1000 /W [{widths}]"
                         + (" /CIDToGIDMap /Identity" if flavor != "cff" else "")
                         + " >>").encode()
            bodies[5] = (b"<< /Type /FontDescriptor /FontName /WVS-CJK "
                         b"/Flags 4 /FontBBox [0 -200 1000 900] /Ascent 880 "
                         b"/Descent -120 /CapHeight 700 /StemV 80 /"
                         + fontfile_key.encode() + b" 6 0 R >>")
            subtype = b" /Subtype /OpenType" if flavor == "cff" else b""
            bodies[6] = (b"<< /Length " + str(len(font_bytes)).encode()
                         + b" /Length1 " + str(len(font_bytes)).encode()
                         + subtype
                         + b" >>\nstream\n" + font_bytes + b"\nendstream")
            bf = "\n".join(f"<{gid:04X}> <{ord(ch):04X}>"
                           for ch, gid in sorted(char_gid.items(),
                                                 key=lambda kv: kv[1]))
            cmap = ("/CIDInit /ProcSet findresource begin\n12 dict begin\n"
                    "begincmap\n/CIDSystemInfo << /Registry (Adobe) "
                    "/Ordering (UCS) /Supplement 0 >> def\n"
                    "/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n"
                    "1 begincodespacerange\n<0000> <FFFF>\n"
                    "endcodespacerange\n"
                    f"{len(char_gid)} beginbfchar\n{bf}\nendbfchar\n"
                    "endcmap\nCMapName currentdict /CMap defineresource pop\n"
                    "end\nend").encode()
            bodies[7] = (b"<< /Length " + str(len(cmap)).encode()
                         + b" >>\nstream\n" + cmap + b"\nendstream")
        else:
            bodies[3] = (b"<< /Type /Font /Subtype /Type0 "
                         b"/BaseFont /STSong-Light /Encoding /UniGB-UCS2-H "
                         b"/DescendantFonts [4 0 R] >>")
            bodies[4] = (b"<< /Type /Font /Subtype /CIDFontType0 "
                         b"/BaseFont /STSong-Light /CIDSystemInfo "
                         b"<< /Registry (Adobe) /Ordering (GB1) "
                         b"/Supplement 2 >> /FontDescriptor 5 0 R /DW 1000 >>")
            bodies[5] = (b"<< /Type /FontDescriptor /FontName /STSong-Light "
                         b"/Flags 6 /FontBBox [0 -200 1000 900] /Ascent 880 "
                         b"/Descent -120 /CapHeight 700 /StemV 80 >>")

        for i, cmds in enumerate(self._pages):
            label = footers[i]
            w = sum(_char_width(c, 8.5) for c in label)
            footer_cmd = ("text", (PAGE_W - w) / 2, MARGIN - 18, label, 8.5,
                          (0.55, 0.58, 0.62))
            stream = "\n".join(render(cmds + [footer_cmd]))
            data = stream.encode("ascii")
            bodies[page_ids[i]] = (
                f"<< /Type /Page /Parent 2 0 R "
                f"/MediaBox [0 0 {PAGE_W:.2f} {PAGE_H:.2f}] "
                f"/Resources << /Font << /F1 3 0 R >> >> "
                f"/Contents {content_ids[i]} 0 R >>").encode()
            bodies[content_ids[i]] = (b"<< /Length " + str(len(data)).encode()
                                      + b" >>\nstream\n" + data + b"\nendstream")

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = {}
        for oid in sorted(bodies):
            offsets[oid] = len(out)
            out += f"{oid} 0 obj\n".encode() + bodies[oid] + b"\nendobj\n"
        xref_pos = len(out)
        max_id = max(bodies)
        out += f"xref\n0 {max_id + 1}\n".encode()
        out += b"0000000000 65535 f \n"
        for oid in range(1, max_id + 1):
            out += f"{offsets[oid]:010d} 00000 n \n".encode()
        info = ""
        if self.title:
            # 文档信息串用 UTF-16BE 带 BOM（PDFDocEncoding 之外的标准做法）
            hex_title = (b"\xfe\xff" + self.title.encode("utf-16-be")).hex().upper()
            info = f"/Info << /Title <{hex_title}> /Producer (WebVulnScanner) >> "
        out += (f"trailer\n<< /Size {max_id + 1} /Root 1 0 R {info}>>\n"
                f"startxref\n{xref_pos}\n%%EOF\n").encode()
        return bytes(out)

    def save(self, path: str):
        with open(path, "wb") as fh:
            fh.write(self.to_bytes())
