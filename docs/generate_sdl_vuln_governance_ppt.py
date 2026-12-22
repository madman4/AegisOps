#!/usr/bin/env python3
"""
基于SDL全链路卡点与安全左移的企业级漏洞治理技术方案 PPT 生成器
严格复刻参考文件《信创环境全域身份纳管与细粒度动态授权治理实践_v2.2.2.pptx》视觉规范。
"""

import argparse
import os
from lxml import etree
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

EMU_PER_INCH = 914400
SLIDE_W_IN = 13.333333
SLIDE_H_IN = 7.5

DEFAULT_VERSION = "v1.3"
DEFAULT_OUTPUT_DIR = "/Users/michael/Documents/ChatGPT/cve_vuln/docs"
DEFAULT_BASE_NAME = "基于SDL全链路卡点与安全左移的漏洞治理技术方案"

# 颜色常量（与参考 PPT 严格一致）
C_NAVY = "004B97"
C_NAVY_DARK = "003B8E"
C_BLUE_MED = "00529B"
C_CYAN = "0086C9"
C_CYAN_BRT = "0093D5"
C_GREEN = "005B28"
C_TEAL = "0F766E"
C_LIME = "BDD12D"
C_SLATE_DARK = "1E293B"
C_SLATE_DEEP = "1E3A5F"
C_TEXT_MAIN = "0F172A"
C_TEXT_BODY = "334155"
C_TEXT_MUTED = "475569"
C_TEXT_LIGHT = "64748B"
C_BORDER = "E2E8F0"
C_BORDER_CARD = "D8E2EE"
C_ORANGE = "B45309"
C_ORANGE_BRT = "EA580C"
C_RED = "E11D48"
C_WHITE = "FFFFFF"

FOOTER_BASE = "基于SDL全链路卡点与安全左移的企业级漏洞治理技术方案 · 全链路产品与技术能力蓝图"
FOOTER_TEXT = f"{FOOTER_BASE} · {DEFAULT_VERSION}"

A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
P_NS = "http://schemas.openxmlformats.org/presentationml/2006/main"

# 封面与封底几何丝带 EMU 精确坐标
COVER_RIBBONS = [
    # 左上 5 块
    (0, 0, 621792, 1691640, "00529B", [(0, 0), (621792, 0), (621792, 1691640), (0, 1481328)]),
    (182880, 0, 676656, 1143000, "003B8E", [(0, 0), (676656, 0), (676656, 1143000), (0, 960120)]),
    (804672, 0, 640080, 1261872, "0093D5", [(0, 0), (640080, 0), (640080, 1261872), (0, 1078992)]),
    (969264, 0, 1773936, 987552, "BDD12D", [(0, 0), (1773936, 0), (1773936, 987552), (0, 502920)]),
    (969264, 0, 475488, 621792, "005B28", [(0, 0), (475488, 0), (475488, 621792), (0, 502920)]),
    # 右下 4 块
    (8412480, 5596128, 1417320, 1261872, "BDD12D", [(0, 0), (1417320, 420624), (1417320, 1261872), (0, 1261872)]),
    (8915400, 5175504, 1828800, 1682496, "004B97", [(0, 0), (1828800, 493776), (1828800, 1682496), (0, 1682496)]),
    (10104120, 4937760, 2087575, 1920240, "0093D5", [(0, 0), (2087575, 502920), (2087575, 1920240), (0, 1920240)]),
    (8915400, 5742432, 914400, 1115568, "005B28", [(0, 0), (914400, 274320), (914400, 1115568), (0, 1115568)]),
    # 右上角迷你几何徽标 4 块
    (9804196, 526694, 140818, 281635, "BDD12D", [(0, 0), (140818, 50292), (140818, 281635), (0, 231343)]),
    (9894722, 436168, 191110, 331928, "004B97", [(0, 0), (191110, 60351), (191110, 331928), (0, 271577)]),
    (10015423, 405993, 201168, 402336, "0093D5", [(0, 0), (201168, 60351), (201168, 402336), (0, 341986)]),
    (9894722, 556869, 50292, 170993, "005B28", [(0, 0), (50292, 20117), (50292, 170993), (0, 150876)]),
]

# 正文页浅色几何角饰 EMU 精确坐标
CONTENT_RIBBONS = [
    # 左上 3 块
    (0, 0, 347472, 713232, "E6F0FA", [(0, 0), (347472, 0), (347472, 713232), (0, 603504)]),
    (347472, 0, 347472, 512064, "E0F2FE", [(0, 0), (347472, 0), (347472, 512064), (0, 411480)]),
    (502920, 0, 822960, 365760, "F3F8DA", [(0, 0), (822960, 0), (822960, 365760), (0, 182880)]),
    # 右下 4 块
    (10744200, 6364224, 667512, 493776, "F3F8DA", [(0, 0), (667512, 201168), (667512, 493776), (0, 493776)]),
    (11018520, 6199632, 758952, 658368, "E6F0FA", [(0, 0), (758952, 219456), (758952, 658368), (0, 658368)]),
    (11484864, 6089904, 706831, 768096, "E0F2FE", [(0, 0), (706831, 182880), (706831, 768096), (0, 768096)]),
    (11018520, 6446520, 393192, 411480, "DCFAE8", [(0, 0), (393192, 118872), (393192, 411480), (0, 411480)]),
]


def rgb(hex_str):
    return RGBColor.from_string(hex_str)


def set_flat_effect(shape):
    """确保形状使用扁平无阴影效果 (<a:effectLst/>)."""
    spPr = shape._element.spPr
    for child in list(spPr):
        if etree.QName(child).localname == "effectLst":
            spPr.remove(child)
    spPr.append(etree.Element(f"{{{A_NS}}}effectLst"))


def set_round_adj(shape, adj_val=6000):
    spPr = shape._element.spPr
    prst = spPr.find(f"{{{A_NS}}}prstGeom")
    if prst is not None:
        avLst = prst.find(f"{{{A_NS}}}avLst")
        if avLst is None:
            avLst = etree.SubElement(prst, f"{{{A_NS}}}avLst")
        for gd in list(avLst):
            avLst.remove(gd)
        gd = etree.SubElement(avLst, f"{{{A_NS}}}gd")
        gd.set("name", "adj")
        gd.set("fmla", f"val {adj_val}")


def apply_font_xml(run, font_name, size_pt, bold=False, color_hex=C_TEXT_MAIN):
    run.font.name = font_name
    run.font.size = Pt(size_pt)
    run.font.bold = bold
    run.font.color.rgb = rgb(color_hex)
    rPr = run._r.get_or_add_rPr()
    for tag in ("latin", "ea", "cs"):
        el = rPr.find(f"{{{A_NS}}}{tag}")
        if el is None:
            el = etree.SubElement(rPr, f"{{{A_NS}}}{tag}")
        el.set("typeface", font_name)


def set_para_spacing(p, line_spacing=1.18, space_after_pt=0, align=PP_ALIGN.LEFT):
    p.alignment = align
    p.line_spacing = line_spacing
    if space_after_pt:
        p.space_after = Pt(space_after_pt)


def add_freeform(slide, idx_id, off_x, off_y, ext_cx, ext_cy, fill_hex, pts):
    path_cmds = []
    for i, (px, py) in enumerate(pts):
        cmd = "moveTo" if i == 0 else "lnTo"
        path_cmds.append(f'<a:{cmd}><a:pt x="{px}" y="{py}"/></a:{cmd}>')
    path_cmds.append("<a:close/>")
    xml = f"""
    <p:sp xmlns:p="{P_NS}" xmlns:a="{A_NS}">
      <p:nvSpPr>
        <p:cNvPr id="{idx_id}" name="Ribbon_{idx_id}"/>
        <p:cNvSpPr><a:spLocks noGrp="1"/></p:cNvSpPr>
        <p:nvPr/>
      </p:nvSpPr>
      <p:spPr>
        <a:xfrm><a:off x="{off_x}" y="{off_y}"/><a:ext cx="{ext_cx}" cy="{ext_cy}"/></a:xfrm>
        <a:custGeom>
          <a:avLst/><a:gdLst/><a:ahLst/><a:cxnLst/>
          <a:rect l="l" t="t" r="r" b="b"/>
          <a:pathLst>
            <a:path w="{ext_cx}" h="{ext_cy}">
              {''.join(path_cmds)}
            </a:path>
          </a:pathLst>
        </a:custGeom>
        <a:solidFill><a:srgbClr val="{fill_hex}"/></a:solidFill>
        <a:ln><a:noFill/></a:ln>
        <a:effectLst/>
      </p:spPr>
      <p:txBody><a:bodyPr rtlCol="0" anchor="ctr"/><a:lstStyle/><a:p><a:endParaRPr/></a:p></p:txBody>
    </p:sp>
    """
    sp = etree.fromstring(xml)
    slide.shapes._spTree.append(sp)


def add_rect(slide, x, y, w, h, fill_hex=None, line_hex=None, line_w_pt=0.75, dashed=False):
    sh = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h)
    )
    if fill_hex:
        sh.fill.solid()
        sh.fill.fore_color.rgb = rgb(fill_hex)
    else:
        sh.fill.background()
    if line_hex:
        sh.line.color.rgb = rgb(line_hex)
        sh.line.width = Pt(line_w_pt)
        if dashed:
            ln = sh._element.spPr.find(f"{{{A_NS}}}ln")
            if ln is not None:
                pd = etree.SubElement(ln, f"{{{A_NS}}}prstDash")
                pd.set("val", "dash")
    else:
        sh.line.fill.background()
    set_flat_effect(sh)
    return sh


def add_round_rect(
    slide, x, y, w, h, fill_hex=None, line_hex=None, line_w_pt=0.75, adj=6000, dashed=False
):
    sh = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h)
    )
    set_round_adj(sh, adj)
    if fill_hex:
        sh.fill.solid()
        sh.fill.fore_color.rgb = rgb(fill_hex)
    else:
        sh.fill.background()
    if line_hex:
        sh.line.color.rgb = rgb(line_hex)
        sh.line.width = Pt(line_w_pt)
        if dashed:
            ln = sh._element.spPr.find(f"{{{A_NS}}}ln")
            if ln is not None:
                pd = etree.SubElement(ln, f"{{{A_NS}}}prstDash")
                pd.set("val", "dash")
    else:
        sh.line.fill.background()
    set_flat_effect(sh)
    return sh


def add_pill(
    slide,
    x,
    y,
    w,
    h,
    text,
    fill_hex,
    text_hex=C_WHITE,
    font_name="PingFang SC",
    font_size=9.5,
    bold=True,
    line_hex=None,
    align=PP_ALIGN.CENTER,
    adj=50000,
):
    sh = add_round_rect(slide, x, y, w, h, fill_hex=fill_hex, line_hex=line_hex, adj=adj)
    tf = sh.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = Inches(0.06)
    tf.margin_right = Inches(0.06)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)
    p = tf.paragraphs[0]
    p.alignment = align
    r = p.add_run()
    r.text = text
    apply_font_xml(r, font_name, font_size, bold=bold, color_hex=text_hex)
    return sh


def add_text(
    slide,
    x,
    y,
    w,
    h,
    text,
    font_name="PingFang SC",
    font_size=10.0,
    bold=False,
    color_hex=C_TEXT_MAIN,
    align=PP_ALIGN.LEFT,
    valign=MSO_ANCHOR.TOP,
    line_spacing=1.18,
    margin_l=0.0,
    margin_r=0.0,
    margin_t=0.0,
    margin_b=0.0,
):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = valign
    tf.margin_left = Inches(margin_l)
    tf.margin_right = Inches(margin_r)
    tf.margin_top = Inches(margin_t)
    tf.margin_bottom = Inches(margin_b)
    lines = text.split("\n")
    for idx, line in enumerate(lines):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        set_para_spacing(p, line_spacing=line_spacing, align=align)
        r = p.add_run()
        r.text = line
        apply_font_xml(r, font_name, font_size, bold=bold, color_hex=color_hex)
    return tb


def add_rich_lines(
    slide,
    x,
    y,
    w,
    h,
    lines_spec,
    font_name="PingFang SC",
    line_spacing=1.20,
    space_after_pt=2.5,
    valign=MSO_ANCHOR.TOP,
):
    """lines_spec: list of list of (text, size_pt, bold, color_hex)"""
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = valign
    tf.margin_left = Inches(0.0)
    tf.margin_right = Inches(0.0)
    tf.margin_top = Inches(0.0)
    tf.margin_bottom = Inches(0.0)
    for idx, runs in enumerate(lines_spec):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        set_para_spacing(
            p,
            line_spacing=line_spacing,
            space_after_pt=space_after_pt if idx < len(lines_spec) - 1 else 0,
            align=PP_ALIGN.LEFT,
        )
        for text, sz, bld, col in runs:
            r = p.add_run()
            r.text = text
            apply_font_xml(r, font_name, sz, bold=bld, color_hex=col)
    return tb


def add_arrow_line(slide, x1, y1, x2, y2, color_hex=C_NAVY, width_pt=1.5, dashed=False, head=True):
    """添加矢量直线/箭头（兼容 LibreOffice 与 PowerPoint）."""
    x = min(x1, x2)
    y = min(y1, y2)
    cx = max(abs(x2 - x1), 0.001)
    cy = max(abs(y2 - y1), 0.001)
    flip_h = ' flipH="1"' if x2 < x1 else ""
    flip_v = ' flipV="1"' if y2 < y1 else ""
    dash_xml = '<a:prstDash val="dash"/>' if dashed else ""
    head_xml = '<a:tailEnd type="triangle" w="med" len="med"/>' if head else ""
    w_emu = int(width_pt * 12700)
    xml = f"""
    <p:cxnSp xmlns:p="{P_NS}" xmlns:a="{A_NS}">
      <p:nvCxnSpPr>
        <p:cNvPr id="900" name="Arrow"/>
        <p:cNvCxnSpPr/>
        <p:nvPr/>
      </p:nvCxnSpPr>
      <p:spPr>
        <a:xfrm{flip_h}{flip_v}>
          <a:off x="{int(x*EMU_PER_INCH)}" y="{int(y*EMU_PER_INCH)}"/>
          <a:ext cx="{int(cx*EMU_PER_INCH)}" cy="{int(cy*EMU_PER_INCH)}"/>
        </a:xfrm>
        <a:prstGeom prst="line"><a:avLst/></a:prstGeom>
        <a:ln w="{w_emu}">
          <a:solidFill><a:srgbClr val="{color_hex}"/></a:solidFill>
          {dash_xml}
          {head_xml}
        </a:ln>
      </p:spPr>
    </p:cxnSp>
    """
    slide.shapes._spTree.append(etree.fromstring(xml))


def add_section_header_bar(slide, x, y, title, font_name, bar_hex=C_NAVY, badge_text=None, badge_x=None, badge_w=1.80):
    add_round_rect(slide, x, y + 0.02, 0.065, 0.22, fill_hex=bar_hex, adj=50000)
    add_text(
        slide,
        x + 0.14,
        y,
        5.5,
        0.28,
        title,
        font_name=font_name,
        font_size=11.5,
        bold=True,
        color_hex=C_TEXT_MAIN,
        valign=MSO_ANCHOR.MIDDLE,
    )
    if badge_text and badge_x is not None:
        add_pill(
            slide,
            badge_x,
            y,
            badge_w,
            0.26,
            badge_text,
            fill_hex="EFF6FF",
            text_hex=C_NAVY,
            font_name=font_name,
            font_size=8.5,
            bold=True,
            line_hex="BFDBFE",
        )


def add_content_chrome(slide, num_str, title, subtitle, font_name):
    for idx, (ox, oy, cx, cy, col, pts) in enumerate(CONTENT_RIBBONS, start=2):
        add_freeform(slide, idx, ox, oy, cx, cy, col, pts)

    # 序号胶囊 + 主标题 + 副标题
    add_pill(
        slide,
        0.50,
        0.29,
        0.48,
        0.34,
        num_str,
        fill_hex=C_NAVY,
        text_hex=C_WHITE,
        font_name=font_name,
        font_size=11.0,
        bold=True,
        adj=24000,
    )
    add_text(
        slide,
        1.08,
        0.25,
        11.75,
        0.42,
        title,
        font_name=font_name,
        font_size=20.0,
        bold=True,
        color_hex=C_TEXT_MAIN,
        valign=MSO_ANCHOR.MIDDLE,
    )
    add_text(
        slide,
        0.50,
        0.72,
        12.33,
        0.25,
        subtitle,
        font_name=font_name,
        font_size=10.0,
        bold=False,
        color_hex=C_TEXT_LIGHT,
        valign=MSO_ANCHOR.MIDDLE,
    )

    # 顶底分割线
    add_rect(slide, 0.50, 1.04, 12.33, 0.012, fill_hex=C_BORDER)
    add_rect(slide, 0.50, 7.00, 12.33, 0.012, fill_hex=C_BORDER)

    # 页脚与页码
    add_text(
        slide,
        0.50,
        7.08,
        11.00,
        0.24,
        FOOTER_TEXT,
        font_name=font_name,
        font_size=9.2,
        bold=False,
        color_hex=C_TEXT_LIGHT,
        valign=MSO_ANCHOR.MIDDLE,
    )
    add_text(
        slide,
        12.15,
        7.08,
        0.68,
        0.24,
        num_str,
        font_name=font_name,
        font_size=11.0,
        bold=True,
        color_hex=C_NAVY,
        align=PP_ALIGN.RIGHT,
        valign=MSO_ANCHOR.MIDDLE,
    )


def build_slide_01_cover(prs, font_name):
    slide = prs.slides.add_slide(prs.slide_layouts[6])

    # 全屏深海科技藏蓝背景（脱离旧模板角饰）
    add_rect(slide, 0.00, 0.00, SLIDE_W_IN, SLIDE_H_IN, fill_hex="0B1F3A")

    # 顶部三色科技细线（研发蓝 / 运维青绿 / 卡点红）
    add_rect(slide, 0.00, 0.00, 7.00, 0.06, fill_hex=C_CYAN)
    add_rect(slide, 7.00, 0.00, 3.20, 0.06, fill_hex=C_TEAL)
    add_rect(slide, 10.20, 0.00, 3.133333, 0.06, fill_hex=C_RED)

    # 右侧视觉分区底板与竖向分割线
    add_rect(slide, 8.35, 0.06, 4.983333, 7.44, fill_hex="0F294A")
    add_rect(slide, 8.35, 0.06, 0.015, 7.44, fill_hex="1E3A5F")

    # ========== 左侧主标题与核心价值区 ==========
    add_pill(
        slide, 0.80, 1.06, 3.92, 0.34,
        "SDL · DEVSECOPS 企业级安全治理方案",
        fill_hex="13345C", text_hex="60A5FA", font_name=font_name,
        font_size=9.8, bold=True, line_hex="2563EB",
    )

    add_text(
        slide, 0.80, 1.66, 7.25, 1.44,
        "基于SDL全链路卡点与安全左移的\n企业级漏洞治理技术方案",
        font_name=font_name, font_size=32.0, bold=True, color_hex=C_WHITE,
        line_spacing=1.24,
    )

    # 主题青色短下划线
    add_rect(slide, 0.80, 3.24, 1.20, 0.055, fill_hex=C_CYAN_BRT)

    add_text(
        slide, 0.80, 3.48, 7.25, 0.72,
        "以研发与运维真实业务链路为纲，植入 G1–G6 自动化安全卡点\n构建「源头左移 · 过程阻断 · 应用+OS运行兜底 · 情报攻防」纵深治理体系",
        font_name=font_name, font_size=12.8, bold=False, color_hex="CBD5E1",
        line_spacing=1.34,
    )

    # 4 枚深色玻璃态核心成效卡片
    kpis = [
        ("60%+", "源头缺陷拦截", "需求/编码左移", "38BDF8"),
        ("0 增量", "高危带病上线", "G1–G6 刚性卡点", "F43F5E"),
        ("↓70%+", "告警误报压降", "可达性交叉验真", "2DD4BF"),
        ("↓80%+", "应急MTTR压降", "TIP+SOAR+攻防", "FBBF24"),
    ]
    kx = 0.80
    for val, lbl, sub, col in kpis:
        add_round_rect(slide, kx, 4.54, 1.66, 1.08, fill_hex="112B4E", line_hex="1E3A5F", adj=6000)
        add_rect(slide, kx, 4.54, 1.66, 0.045, fill_hex=col)
        add_text(
            slide, kx + 0.12, 4.66, 1.42, 0.36, val,
            font_name=font_name, font_size=19.0, bold=True, color_hex=col,
        )
        add_text(
            slide, kx + 0.12, 5.06, 1.42, 0.22, lbl,
            font_name=font_name, font_size=9.5, bold=True, color_hex=C_WHITE,
        )
        add_text(
            slide, kx + 0.12, 5.30, 1.42, 0.20, sub,
            font_name=font_name, font_size=8.2, bold=False, color_hex="94A3B8",
        )
        kx += 1.81

    # 底部落款行
    add_rect(slide, 0.80, 6.02, 7.10, 0.012, fill_hex="1E3A5F")
    add_text(
        slide, 0.80, 6.22, 1.45, 0.34, "2026年12月",
        font_name=font_name, font_size=13.5, bold=True, color_hex=C_WHITE, valign=MSO_ANCHOR.MIDDLE,
    )
    add_pill(
        slide, 2.30, 6.25, 0.72, 0.28, DEFAULT_VERSION,
        fill_hex=C_CYAN, text_hex=C_WHITE, font_name=font_name, font_size=10.0, bold=True,
    )
    add_text(
        slide, 3.16, 6.25, 4.75, 0.28, "面向研发、运维与安全团队的端到端技术蓝图",
        font_name=font_name, font_size=9.8, bold=False, color_hex="94A3B8", valign=MSO_ANCHOR.MIDDLE,
    )

    # ========== 右侧：SDL 全链路卡点演进缩略图 ==========
    add_text(
        slide, 8.72, 0.84, 4.22, 0.28, "SDL 业务链路 × 安全卡点全景",
        font_name=font_name, font_size=11.8, bold=True, color_hex="93C5FD",
    )
    add_text(
        slide, 8.72, 1.14, 4.22, 0.22, "四层纵深防线 · 实战经验双向反哺",
        font_name=font_name, font_size=8.8, bold=False, color_hex="94A3B8",
    )

    stages = [
        ("01 源头左移", "G1 / G2", "38BDF8", "0284C7",
         "分级安全需求 · STRIDE威胁建模 · 安全SDK与IDE防错"),
        ("02 供应链与扫描", "G3", "F43F5E", "BE123C",
         "代码托管防泄密 · SBOM全栈账本 · SAST/SCA/IAST"),
        ("03 修复与可信发布", "G4 / G5", "2DD4BF", "0F766E",
         "动态SLA工单闭环 · 双签豁免补偿 · Cosign/OPA验签"),
        ("04 运行与实战运营", "G6 / 运营", "FBBF24", "D97706",
         "应用/OS热修与兜底 · DaC规则审计 · 情报/SOAR/红黑/ASRC"),
    ]
    sy = 1.52
    for idx_s, (st_title, st_gate, bar_col, pill_col, st_desc) in enumerate(stages):
        add_round_rect(slide, 8.72, sy, 4.22, 1.00, fill_hex="133258", line_hex="1E4270", adj=6000)
        add_rect(slide, 8.72, sy, 0.07, 1.00, fill_hex=bar_col)
        add_text(
            slide, 8.92, sy + 0.14, 2.75, 0.26, st_title,
            font_name=font_name, font_size=11.0, bold=True, color_hex=C_WHITE, valign=MSO_ANCHOR.MIDDLE,
        )
        add_pill(
            slide, 11.78, sy + 0.14, 1.00, 0.25, st_gate,
            fill_hex=pill_col, text_hex=C_WHITE, font_name=font_name, font_size=8.2, bold=True,
        )
        add_text(
            slide, 8.92, sy + 0.50, 3.86, 0.38, st_desc,
            font_name=font_name, font_size=8.8, bold=False, color_hex="CBD5E1", valign=MSO_ANCHOR.MIDDLE,
        )
        if idx_s < 3:
            add_arrow_line(slide, 10.83, sy + 1.00, 10.83, sy + 1.24, color_hex="38BDF8", width_pt=1.5)
        sy += 1.24

    add_pill(
        slide, 8.72, 6.48, 4.22, 0.38,
        "实战经验与检测规则持续反哺 SDL 源头卡点",
        fill_hex="13345C", text_hex="93C5FD", font_name=font_name, font_size=8.8, bold=True, line_hex="2563EB", adj=8000,
    )


def build_slide_02_pain_points(prs, font_name):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_chrome(
        slide,
        "01",
        "漏洞治理痛点与SDL安全左移破局思路",
        "直击业务链路四大结构性断层与 30 倍成本放大效应，以“四维范式跃迁 + 务实灰度落地”打通安全左移最后一公里",
        font_name,
    )

    # ========== 第一层：现状诊断（业务链路断层 × 成本指数放大） ==========
    C_CRIMSON = "BE123C"
    add_round_rect(slide, 0.50, 1.14, 1.02, 2.08, fill_hex="FFF1F2", line_hex="FECDD3")
    add_rect(slide, 0.50, 1.14, 1.02, 0.06, fill_hex=C_CRIMSON)
    add_text(
        slide, 0.54, 1.32, 0.94, 0.28, "现状诊断",
        font_name=font_name, font_size=11.0, bold=True, color_hex=C_CRIMSON, align=PP_ALIGN.CENTER,
    )
    add_text(
        slide, 0.54, 1.66, 0.94, 0.44, "业务链路\n四大断层",
        font_name=font_name, font_size=9.2, bold=True, color_hex=C_TEXT_MAIN, align=PP_ALIGN.CENTER, line_spacing=1.20,
    )
    add_pill(
        slide, 0.57, 2.26, 0.88, 0.26, "成本放大30x",
        fill_hex=C_CRIMSON, text_hex=C_WHITE, font_name=font_name, font_size=8.0, bold=True,
    )
    add_text(
        slide, 0.54, 2.62, 0.94, 0.44, "越晚发现\n代价越高",
        font_name=font_name, font_size=8.2, bold=False, color_hex=C_TEXT_MUTED, align=PP_ALIGN.CENTER, line_spacing=1.20,
    )

    diag_cards = [
        ("① 需求设计期", "源头安全缺位",
         "缺分级安全基线与威胁建模，越权与泄露等架构缺陷在设计期即被埋下。",
         "1x", 0.36, C_NAVY, "EFF6FF"),
        ("② 编码构建期", "供应链与AI代码黑盒",
         "传递依赖无SBOM，AI生成代码与外包交付缺门禁，带病合入主干。",
         "5x", 0.86, C_CYAN, "E0F2FE"),
        ("③ 测试发布期", "误报轰炸与赶工绕过",
         "工具孤岛缺可达性验真，研发陷入告警疲劳，临上线靠特批带病放行。",
         "15x", 1.54, C_ORANGE_BRT, "FFEDD5"),
        ("④ 生产运行期", "事后救火与反复回潮",
         "0day人工盲查数天；应用热修未溯源且OS补丁不敢重启导致长期带洞。",
         "30x", 2.34, C_CRIMSON, "FFE4E6"),
    ]
    dx = 1.66
    for i, (st, head, desc, mult, bar_w, col, track_bg) in enumerate(diag_cards):
        add_round_rect(slide, dx, 1.14, 2.66, 2.08, fill_hex=C_WHITE, line_hex=C_BORDER_CARD)
        add_rect(slide, dx, 1.14, 2.66, 0.055, fill_hex=col)
        add_text(
            slide, dx + 0.14, 1.24, 2.38, 0.24, st,
            font_name=font_name, font_size=9.5, bold=True, color_hex=col,
        )
        add_text(
            slide, dx + 0.14, 1.49, 2.38, 0.24, head,
            font_name=font_name, font_size=10.5, bold=True, color_hex=C_TEXT_MAIN,
        )
        add_text(
            slide, dx + 0.14, 1.77, 2.38, 0.64, desc,
            font_name=font_name, font_size=8.3, bold=False, color_hex=C_TEXT_MUTED, line_spacing=1.22,
        )
        # 修复成本倍率可视化条
        add_text(
            slide, dx + 0.14, 2.50, 1.30, 0.24, "修复成本倍率",
            font_name=font_name, font_size=8.0, bold=False, color_hex=C_TEXT_LIGHT, valign=MSO_ANCHOR.MIDDLE,
        )
        add_text(
            slide, dx + 1.52, 2.46, 1.00, 0.28, mult,
            font_name=font_name, font_size=13.5, bold=True, color_hex=col, align=PP_ALIGN.RIGHT, valign=MSO_ANCHOR.MIDDLE,
        )
        add_round_rect(slide, dx + 0.14, 2.82, 2.38, 0.24, fill_hex="F1F5F9", adj=50000)
        add_round_rect(slide, dx + 0.14, 2.82, bar_w, 0.24, fill_hex=col, adj=50000)
        if i < 3:
            add_arrow_line(slide, dx + 2.66, 2.12, dx + 2.84, 2.12, color_hex=col, width_pt=1.5)
        dx += 2.84

    # ========== 第二层：破局思路（四维治理范式跃迁） ==========
    transitions = [
        ("01 卡点机制跃迁", C_NAVY, "F1F6FD", "BFDBFE",
         "上线前突击扫漏、表格人工催改",
         "Dev/Ops主线植入 G1–G6 自动门禁，增量高危 0 放行"),
        ("02 风险研判跃迁", C_CYAN, "EEF8FD", "BAE6FD",
         "唯CVSS分数论、海量误报轰炸研发",
         "ASPM代码到云路径 + 可达性验真，误报噪音压降 ≥70%"),
        ("03 资产底数跃迁", C_TEAL, "EEF9F3", "A7F3D0",
         "Excel手工台账、0day人工盲查数天",
         "自研SBOM + 外包VEX准入 + OS与运行指纹，0day 秒级定界"),
        ("04 运营闭环跃迁", C_ORANGE, "FFFBF2", "FDE68A",
         "修完即止、缺规则审计、同类漏洞再犯",
         "DaC规则保鲜 + TIP/SOAR + 红黑/ASRC实战反哺，MTTR↓80%+"),
    ]
    tx = 0.50
    for tt, tc, tbg, tbdr, old_txt, new_txt in transitions:
        add_round_rect(slide, tx, 3.36, 2.96, 1.96, fill_hex="F8FAFC", line_hex="CBD5E1")
        add_rect(slide, tx, 3.36, 2.96, 0.055, fill_hex=tc)
        add_text(
            slide, tx + 0.14, 3.47, 2.68, 0.24, tt,
            font_name=font_name, font_size=10.5, bold=True, color_hex=tc,
        )
        # 旧模式
        add_round_rect(slide, tx + 0.12, 3.77, 2.72, 0.54, fill_hex=C_WHITE, line_hex=C_BORDER)
        add_pill(
            slide, tx + 0.20, 3.92, 0.32, 0.24, "旧",
            fill_hex="E2E8F0", text_hex=C_TEXT_MUTED, font_name=font_name, font_size=8.0, bold=True, adj=18000,
        )
        add_text(
            slide, tx + 0.58, 3.81, 2.18, 0.46, old_txt,
            font_name=font_name, font_size=8.3, bold=False, color_hex=C_TEXT_LIGHT, valign=MSO_ANCHOR.MIDDLE, line_spacing=1.15,
        )
        # 向下跃迁箭头
        add_arrow_line(slide, tx + 1.48, 4.31, tx + 1.48, 4.49, color_hex=tc, width_pt=1.5)
        # 新范式
        add_round_rect(slide, tx + 0.12, 4.49, 2.72, 0.70, fill_hex=tbg, line_hex=tbdr)
        add_pill(
            slide, tx + 0.20, 4.72, 0.32, 0.24, "新",
            fill_hex=tc, text_hex=C_WHITE, font_name=font_name, font_size=8.0, bold=True, adj=18000,
        )
        add_text(
            slide, tx + 0.58, 4.54, 2.18, 0.60, new_txt,
            font_name=font_name, font_size=8.5, bold=True, color_hex=C_TEXT_MAIN, valign=MSO_ANCHOR.MIDDLE, line_spacing=1.18,
        )
        tx += 3.12

    # ========== 第三层：务实落地铁律（降摩擦、防抵触） ==========
    add_round_rect(slide, 0.50, 5.46, 12.33, 1.40, fill_hex="F4F8FD", line_hex="C3DAF4")
    add_round_rect(slide, 0.62, 5.58, 1.78, 1.16, fill_hex=C_NAVY)
    add_text(
        slide, 0.70, 5.72, 1.62, 0.28, "务实落地铁律",
        font_name=font_name, font_size=11.2, bold=True, color_hex=C_WHITE, align=PP_ALIGN.CENTER,
    )
    add_text(
        slide, 0.70, 6.08, 1.62, 0.48, "降低研运摩擦\n确保推得动、落得下",
        font_name=font_name, font_size=8.5, bold=False, color_hex="DBEAFE", align=PP_ALIGN.CENTER, line_spacing=1.24,
    )

    principles = [
        ("01 灰度卡点平滑过渡", C_NAVY, "EBF3FC",
         "前2周 Shadow 仅观测不阻断 → 再仅拦截增量P0与硬编码密钥 → 成熟后收紧存量，绝不“一刀切”卡死发版。"),
        ("02 默认安全替研发减负", C_CYAN, "E0F2FE",
         "提供统一安全SDK、IDE一键纠偏、AI修复Diff补丁及带补偿条件的双签临时豁免，把改漏成本降到最低。"),
        ("03 安全大使协同共治", C_TEAL, "CCFBF1",
         "各业务研发线设立 Security Champion 接口人，按团队度量按时修复率与复发率，变“逼着改”为“产研共建”。"),
    ]
    px = 2.54
    for pt, pc, pbg, pd in principles:
        add_round_rect(slide, px, 5.58, 3.32, 1.16, fill_hex=C_WHITE, line_hex="D3E3F8")
        add_rect(slide, px, 5.58, 3.32, 0.05, fill_hex=pc)
        add_pill(
            slide, px + 0.14, 5.70, 1.72, 0.24, pt,
            fill_hex=pbg, text_hex=pc, font_name=font_name, font_size=8.8, bold=True,
        )
        add_text(
            slide, px + 0.14, 6.00, 3.04, 0.66, pd,
            font_name=font_name, font_size=8.4, bold=False, color_hex=C_TEXT_BODY, line_spacing=1.22,
        )
        px += 3.48


def build_slide_03_arch(prs, font_name):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_chrome(
        slide,
        "02",
        "总体技术架构：基于SDL业务链路的全流程卡点蓝图",
        "清晰划分“研发(Dev)—运维(Ops)”业务交付主线与“安全(Sec)”能力支撑域，在关键节点植入G1~G6刚性自动化卡点",
        font_name,
    )

    # 顶部域标识条（明确划分 研发侧 vs 运维侧）
    add_pill(
        slide, 0.45, 1.12, 1.18, 0.25, "角色泳道划分",
        fill_hex="F1F5F9", text_hex=C_TEXT_BODY, font_name=font_name, font_size=8.4, bold=True, line_hex="CBD5E1", adj=18000,
    )
    add_pill(
        slide, 1.72, 1.12, 7.36, 0.25, "研发侧（Dev）· 需求设计 / 编码托管 / CI构建 / 缺陷修复",
        fill_hex="EBF3FC", text_hex=C_NAVY, font_name=font_name, font_size=8.8, bold=True, line_hex="93C5FD", adj=18000,
    )
    add_pill(
        slide, 9.24, 1.12, 3.64, 0.25, "运维侧（Ops）· 可信发布 / 生产运行",
        fill_hex="DCFAE8", text_hex=C_GREEN, font_name=font_name, font_size=8.8, bold=True, line_hex="86EFAC", adj=18000,
    )

    # 6 列精确网格坐标
    cols = [
        (1.72, 1.72),
        (3.60, 1.72),
        (5.48, 1.72),
        (7.36, 1.72),
        (9.24, 1.74),
        (11.14, 1.74),
    ]

    # ========== 泳道 1：研发 / 运维业务交付主链路 ==========
    add_round_rect(slide, 0.45, 1.43, 1.18, 1.10, fill_hex="F8FAFC", line_hex="CBD5E1")
    add_pill(slide, 0.55, 1.52, 0.98, 0.25, "研发 Dev", fill_hex=C_NAVY, text_hex=C_WHITE, font_name=font_name, font_size=8.5, bold=True)
    add_pill(slide, 0.55, 1.82, 0.98, 0.25, "运维 Ops", fill_hex=C_GREEN, text_hex=C_WHITE, font_name=font_name, font_size=8.5, bold=True)
    add_text(
        slide, 0.50, 2.15, 1.08, 0.28, "业务交付主线",
        font_name=font_name, font_size=8.4, bold=True, color_hex=C_TEXT_BODY, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE,
    )

    biz_nodes = [
        ("① 需求与方案", C_NAVY, "EBF3FC", "BFDBFE", "• PRD需求评审\n• 架构接口设计\n• 新组件选型"),
        ("② 编码与托管", C_NAVY, "EBF3FC", "BFDBFE", "• IDE本地编码\n• Git提交与MR\n• 开源依赖引入"),
        ("③ CI构建测试", C_NAVY, "EBF3FC", "BFDBFE", "• 自动编译打包\n• 容器镜像构建\n• 测试环境联调"),
        ("④ 修复与复测", C_NAVY, "EBF3FC", "BFDBFE", "• 领取治理工单\n• 提交Fix代码\n• 回归验证销项"),
        ("⑤ 变更与发布", C_GREEN, "DCFAE8", "86EFAC", "• 制品入库校验\n• K8s部署上线\n• 灰度/金丝雀"),
        ("⑥ 生产运行", C_GREEN, "DCFAE8", "86EFAC", "• 主机/容器运维\n• OS补丁/内核热修\n• 暴露面与应急"),
    ]
    for i, ((cx, cw), (bt, bc, bhbg, bbdr, bbody)) in enumerate(zip(cols, biz_nodes)):
        add_round_rect(slide, cx, 1.43, cw, 1.10, fill_hex=C_WHITE, line_hex=bbdr)
        add_rect(slide, cx, 1.43, cw, 0.055, fill_hex=bc)
        add_rect(slide, cx + 0.02, 1.485, cw - 0.04, 0.28, fill_hex=bhbg)
        add_text(
            slide, cx + 0.06, 1.49, cw - 0.12, 0.27, bt,
            font_name=font_name, font_size=9.2, bold=True, color_hex=bc, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE,
        )
        add_text(
            slide, cx + 0.10, 1.81, cw - 0.20, 0.68, bbody,
            font_name=font_name, font_size=8.1, bold=False, color_hex=C_TEXT_BODY, line_spacing=1.22,
        )
        if i < 5:
            nx = cols[i + 1][0]
            arr_col = C_TEAL if i == 3 else (C_GREEN if i >= 4 else C_NAVY)
            add_arrow_line(slide, cx + cw, 1.98, nx, 1.98, color_hex=arr_col, width_pt=1.6)

    # ========== 泳道 2（视觉核心）：安全卡点门禁带 ==========
    C_CRIMSON = "BE123C"
    C_AMBER_DARK = "C2410C"
    add_round_rect(slide, 0.45, 2.71, 1.18, 0.98, fill_hex=C_CRIMSON)
    add_text(
        slide, 0.49, 2.79, 1.10, 0.26, "安全卡点",
        font_name=font_name, font_size=10.5, bold=True, color_hex=C_WHITE, align=PP_ALIGN.CENTER,
    )
    add_text(
        slide, 0.49, 3.04, 1.10, 0.22, "门禁强拦截",
        font_name=font_name, font_size=8.4, bold=False, color_hex="FFE4E6", align=PP_ALIGN.CENTER,
    )
    add_pill(
        slide, 0.56, 3.33, 0.96, 0.24, "未过禁行",
        fill_hex="FFE4E6", text_hex=C_CRIMSON, font_name=font_name, font_size=8.2, bold=True,
    )

    add_round_rect(slide, 1.68, 2.71, 11.24, 0.98, fill_hex="FFF5F5", line_hex="FCA5A5", line_w_pt=1.0, dashed=True)

    gates = [
        ("G1 设计卡点", "无安全需求/威胁建模", "阻断入Sprint", C_CRIMSON, "FFE4E6", "FDA4AF"),
        ("G2 提交卡点", "硬编码密钥/投毒依赖", "阻断Push/MR", C_CRIMSON, "FFE4E6", "FDA4AF"),
        ("G3 构建卡点", "增量极/高危扫描告警", "阻断构建打包", C_CRIMSON, "FFE4E6", "FDA4AF"),
        ("G4 消缺卡点", "超期P0/P1无有效豁免", "阻断提测发布", C_CRIMSON, "FFE4E6", "FDA4AF"),
        ("G5 发布卡点", "未Cosign签名/OPA未过", "K8s禁止拉起", C_CRIMSON, "FFE4E6", "FDA4AF"),
        ("G6 运行卡点", "有毒组合/在野利用", "虚拟补丁止血", C_AMBER_DARK, "FFEDD5", "FDBA74"),
    ]
    for (cx, cw), (gt, gcond, gact, gc, gbg, gbdr) in zip(cols, gates):
        add_round_rect(slide, cx, 2.79, cw, 0.82, fill_hex=C_WHITE, line_hex=gbdr)
        add_rect(slide, cx, 2.79, cw, 0.05, fill_hex=gc)
        add_pill(
            slide, cx + 0.14, 2.87, cw - 0.28, 0.22, gt,
            fill_hex=gc, text_hex=C_WHITE, font_name=font_name, font_size=8.0, bold=True,
        )
        add_text(
            slide, cx + 0.06, 3.12, cw - 0.12, 0.20, gcond,
            font_name=font_name, font_size=7.7, bold=False, color_hex=C_TEXT_MUTED, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE,
        )
        add_pill(
            slide, cx + 0.14, 3.34, cw - 0.28, 0.22, gact,
            fill_hex=gbg, text_hex=gc, font_name=font_name, font_size=7.9, bold=True, line_hex=gbdr,
        )
        # 向上阻断箭头直击对应业务节点
        mid_x = cx + cw / 2.0
        add_arrow_line(slide, mid_x, 2.79, mid_x, 2.53, color_hex=gc, width_pt=1.6)

    # ========== 泳道 3：安全侧技术能力支撑与持续运营 ==========
    add_round_rect(slide, 0.45, 3.85, 1.18, 1.88, fill_hex=C_SLATE_DEEP)
    add_text(
        slide, 0.49, 4.02, 1.10, 0.28, "安全侧",
        font_name=font_name, font_size=11.0, bold=True, color_hex=C_WHITE, align=PP_ALIGN.CENTER,
    )
    add_text(
        slide, 0.49, 4.30, 1.10, 0.24, "Sec / SecOps",
        font_name=font_name, font_size=8.4, bold=True, color_hex="93C5FD", align=PP_ALIGN.CENTER,
    )
    add_text(
        slide, 0.49, 4.64, 1.10, 0.90, "能力赋能\n规则审计\n情报应急\n攻防众测",
        font_name=font_name, font_size=8.3, bold=False, color_hex="E2E8F0", align=PP_ALIGN.CENTER, line_spacing=1.28,
    )

    add_round_rect(slide, 1.68, 3.85, 11.24, 1.88, fill_hex="F8FAFC", line_hex="94A3B8", line_w_pt=1.0, dashed=True)

    # 上排：3 大安全技术能力支撑卡（精准支撑 G1/G2、G3/G4、G5/G6）
    sec_cards = [
        (1.74, 3.58, "S1 源头左移与供应链能力", "支撑 G1 / G2", C_NAVY, "EBF3FC",
         "• 分级安全需求基线 + STRIDE威胁建模\n• 多语言编码规范 + 统一安全SDK + IDE防错\n• Gitleaks密钥拦截 + CycloneDX SBOM台账"),
        (5.48, 3.60, "S2 纵深检测与闭环治理能力", "支撑 G3 / G4", "0369A1", "E0F2FE",
         "• SAST/SCA/IAST/DAST + 业务逻辑人工审计\n• 跨引擎去重 + 函数可达性验真（误报↓70%）\n• EPSS动态定级 + ITSM双向闭环 + 双签豁免"),
        (9.24, 3.62, "S3 可信准出与运行态兜底能力", "支撑 G5 / G6", C_TEAL, "CCFBF1",
         "• Cosign制品签名 + K8s OPA/Kyverno准入验签\n• CNAPP/OVAL体检 + OS黄金镜像与有毒组合收敛\n• kpatch内核热修/Ansible回滚 + RASP/WAF止血"),
    ]
    for sx, sw, st, stag, sc, shbg, sbody in sec_cards:
        add_round_rect(slide, sx, 3.93, sw, 1.02, fill_hex=C_WHITE, line_hex="CBD5E1")
        add_rect(slide, sx, 3.93, sw, 0.05, fill_hex=sc)
        add_rect(slide, sx + 0.02, 3.98, sw - 0.04, 0.27, fill_hex=shbg)
        add_text(
            slide, sx + 0.08, 3.99, sw - 1.15, 0.25, st,
            font_name=font_name, font_size=9.1, bold=True, color_hex=sc, valign=MSO_ANCHOR.MIDDLE,
        )
        add_pill(
            slide, sx + sw - 1.06, 4.01, 0.98, 0.20, stag,
            fill_hex=sc, text_hex=C_WHITE, font_name=font_name, font_size=7.4, bold=True,
        )
        add_text(
            slide, sx + 0.10, 4.29, sw - 0.20, 0.62, sbody,
            font_name=font_name, font_size=8.0, bold=False, color_hex=C_TEXT_BODY, line_spacing=1.22,
        )

    # 6 条向上能力供给箭头（从 S1/S2/S3 顶部指向对应门禁卡底缘 y=3.61）
    for cx, cw in cols:
        mid_x = cx + cw / 2.0
        add_arrow_line(slide, mid_x, 3.93, mid_x, 3.61, color_hex=C_SLATE_DEEP, width_pt=1.3)

    # 下排：规则审计、情报应急、红黑对抗与ASRC众测三栏反哺条（与上排三卡精确对齐）
    ops_bars = [
        (1.74, 3.58, "规则质量管理与审计（DaC）", C_ORANGE, "FFFBF2", "F5D7A1",
         "统一纳管研发门禁与运行WAF/IDS/Sigma规则，\n审计TP/FP误报与 //NOSONAR 绕过并调优反哺"),
        (5.48, 3.60, "安全情报遥感与SOAR持续应急", C_ORANGE_BRT, "FFF7ED", "FDBA74",
         "7×24多源CVE/KEV/PoC遥感 → 秒级碰撞SBOM\n与运行指纹 → SOAR一键拉群三阶段联动止血"),
        (9.24, 3.62, "红黑对抗与ASRC众测运营", C_CRIMSON, "FFF1F2", "FDA4AF",
         "常态化红黑实战攻防演练 + ASRC白帽众测悬赏，\n深挖未知业务逻辑漏洞并反哺SDL源头卡点"),
    ]
    for ox, ow, ot, oc, obg, obdr, obody in ops_bars:
        add_round_rect(slide, ox, 5.02, ow, 0.65, fill_hex=obg, line_hex=obdr)
        add_rect(slide, ox, 5.02, 0.06, 0.65, fill_hex=oc)
        add_text(
            slide, ox + 0.13, 5.05, ow - 0.22, 0.20, ot,
            font_name=font_name, font_size=8.9, bold=True, color_hex=oc, valign=MSO_ANCHOR.MIDDLE,
        )
        add_text(
            slide, ox + 0.13, 5.27, ow - 0.22, 0.36, obody,
            font_name=font_name, font_size=7.7, bold=False, color_hex=C_TEXT_BODY, line_spacing=1.18, valign=MSO_ANCHOR.MIDDLE,
        )

    # ========== 底部通栏技术底座 ==========
    add_round_rect(slide, 0.45, 5.84, 12.43, 1.04, fill_hex="F1F5F9", line_hex="CBD5E1")
    add_round_rect(slide, 0.55, 5.93, 2.44, 0.86, fill_hex=C_NAVY)
    add_text(
        slide, 0.63, 6.00, 2.28, 0.42, "ASOC 统一应用安全\n编排与治理底座",
        font_name=font_name, font_size=10.5, bold=True, color_hex=C_WHITE, align=PP_ALIGN.CENTER, line_spacing=1.14,
    )
    add_text(
        slide, 0.63, 6.48, 2.28, 0.24, "统一策略引擎 × 资产/SBOM总线",
        font_name=font_name, font_size=8.0, bold=False, color_hex="DBEAFE", align=PP_ALIGN.CENTER,
    )

    bases = [
        ("研发左移工具链（产品/开源能力）", C_NAVY,
         "Threat Dragon 威胁建模 · Jira/飞书需求卡点 ·\nSonarLint/Semgrep IDE · GitLab/Gitleaks · Nexus"),
        ("检测、发布与运行防护产品栈", C_CYAN,
         "CodeQL/Trivy/洞态IAST · Cosign/OPA ·\nPacker黄金镜像 · kpatch/Ansible · CNAPP/RASP"),
        ("规则审计、情报与攻防众测中枢", C_GREEN,
         "DaC规则中心 · TIP情报雷达 · AgenticSOC ·\nSOAR作战室 · 红黑演练平台 · ASRC众测平台"),
    ]
    bsx = 3.12
    for bt, bc, btxt in bases:
        add_round_rect(slide, bsx, 5.93, 3.16, 0.86, fill_hex=C_WHITE, line_hex="CBD5E1")
        add_rect(slide, bsx, 5.93, 3.16, 0.05, fill_hex=bc)
        add_text(
            slide, bsx + 0.12, 6.01, 2.92, 0.22, bt,
            font_name=font_name, font_size=9.1, bold=True, color_hex=bc,
        )
        add_text(
            slide, bsx + 0.12, 6.26, 2.92, 0.48, btxt,
            font_name=font_name, font_size=8.0, bold=False, color_hex=C_TEXT_MUTED, line_spacing=1.18,
        )
        bsx += 3.25


def build_slide_04_shift_left(prs, font_name):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_chrome(
        slide,
        "03",
        "源头左移：软件开发安全需求、方案设计与安全编码规范",
        "聚焦SDL最前端“需求设计+编码实现”两大源头，通过基线标准化、威胁建模与IDE实时防错，在敲代码前消除60%隐患",
        font_name,
    )

    cols = [
        ("01", "安全需求与方案设计", "安全基线 · 威胁建模 · 准入评审", C_NAVY, "F1F6FD", "D3E3F8", "DBEAFE",
         [("1", "分级安全需求基线自动匹配",
           "按等保级别、数据敏感度（L1~L4）及公网暴露面，从需求库自动注入身份认证、越权校验、脱敏加密与审计日志条款。"),
          ("2", "STRIDE 威胁建模与DFD评审",
           "面向核心系统绘制数据流图(DFD)，针对欺骗/篡改/抵赖/泄露/拒绝服务/提权六维风险，评审并输出架构缓解措施。"),
          ("3", "新组件/跨网架构准入评估",
           "严控新增中间件、数据库与第三方接口引入，禁止高危协议明文传输与默认弱凭证上线，输出架构安全签字单。")],
         "Gate G1：安全需求完整率 100% · 高危威胁设计缓解率 100%"),
        ("02", "安全编码与设计规范", "编码红线 · 安全SDK · IDE防错", C_CYAN, "EEF8FD", "CAE8F7", "E0F2FE",
         [("1", "多语言安全编码红线规范",
           "覆盖Java/Go/Python/JS/SQL等，明确参数化查询防注入、严格对象级鉴权、SSRF白名单、安全反序列化与强加密算法红线。"),
          ("2", "统一公共安全SDK与默认组件",
           "将加解密(国密SM2/SM4)、防XSS转义、文件上传校验、JWT验签与脱敏封装为企业标准SDK，让“安全成为默认选项”。"),
          ("3", "IDE 实时安全编码插件与AI纠偏",
           "在VSCode/IntelliJ嵌入轻量静态插件，编码即标红SQL注入/硬编码密钥/不安全函数，并给出符合公司规范的一键修复建议。")],
         "能力支撑：编码规范库 + 统一安全SDK + SonarLint / Semgrep IDE"),
        ("03", "左移流程嵌入与赋能支撑", "项目管理联动 · 平台化 · 知识反哺", C_GREEN, "EEF9F3", "C6EBD8", "DCFAE8",
         [("1", "研发项目管理平台强卡点联动",
           "与Jira/飞书项目/禅道打通：PRD未关联安全需求核对单或高风险架构未经安全评审，流程自动拦截无法流转至Sprint排期。"),
          ("2", "自动化威胁建模工具链落地",
           "引入OWASP Threat Dragon / IriusRisk模板库，将常见微服务、API网关、大数据链路威胁模型模板化，降低评审耗时。"),
          ("3", "缺陷反哺规范与研发安全赋能",
           "将下游扫描与生产漏测的典型漏洞（如越权/组件误用）按季度提炼为编码反例案例库，驱动研发安全意识与规范持续演进。")],
         "落地成效：设计编码期拦截 ≥60% 逻辑越权与注入类常见缺陷"),
    ]

    cx = 0.50
    for num, c_title, c_sub, col, bg, bdr, wm_col, items, footer in cols:
        add_round_rect(slide, cx, 1.18, 3.96, 4.92, fill_hex=bg, line_hex=bdr)
        # 大号淡色水印序号
        add_text(
            slide, cx + 2.86, 1.24, 1.00, 0.58, num,
            font_name=font_name, font_size=30.0, bold=True, color_hex=wm_col, align=PP_ALIGN.RIGHT,
        )
        add_pill(
            slide, cx + 0.16, 1.28, 1.72, 0.28, f"模块 {num}",
            fill_hex=col, text_hex=C_WHITE, font_name=font_name, font_size=8.8, bold=True,
        )
        add_text(
            slide, cx + 0.16, 1.62, 3.55, 0.28, c_title,
            font_name=font_name, font_size=12.5, bold=True, color_hex=C_TEXT_MAIN,
        )
        add_text(
            slide, cx + 0.16, 1.90, 3.55, 0.22, c_sub,
            font_name=font_name, font_size=8.8, bold=False, color_hex=col,
        )

        iy = 2.22
        for idx_s, it_title, it_desc in items:
            add_round_rect(slide, cx + 0.14, iy, 3.68, 1.10, fill_hex=C_WHITE, line_hex=bdr)
            add_pill(
                slide, cx + 0.24, iy + 0.10, 0.28, 0.28, idx_s,
                fill_hex=wm_col, text_hex=col, font_name=font_name, font_size=9.2, bold=True, adj=50000,
            )
            add_text(
                slide, cx + 0.60, iy + 0.10, 3.12, 0.26, it_title,
                font_name=font_name, font_size=10.0, bold=True, color_hex=C_TEXT_MAIN, valign=MSO_ANCHOR.MIDDLE,
            )
            add_text(
                slide, cx + 0.24, iy + 0.41, 3.48, 0.64, it_desc,
                font_name=font_name, font_size=8.3, bold=False, color_hex=C_TEXT_MUTED, line_spacing=1.18,
            )
            iy += 1.18

        add_pill(
            slide, cx + 0.14, 5.76, 3.68, 0.28, footer,
            fill_hex=C_WHITE, text_hex=col, font_name=font_name, font_size=8.1, bold=True, line_hex=bdr,
        )
        cx += 4.18

    # 列间小箭头
    add_arrow_line(slide, 4.46, 3.60, 4.68, 3.60, color_hex=C_NAVY, width_pt=1.8)
    add_arrow_line(slide, 8.64, 3.60, 8.86, 3.60, color_hex=C_CYAN, width_pt=1.8)

    # 底部协同闭环条
    add_round_rect(slide, 0.50, 6.22, 12.33, 0.66, fill_hex="F8FAFC", line_hex=C_BORDER)
    add_pill(
        slide, 0.64, 6.37, 1.56, 0.34, "源头左移协同链",
        fill_hex=C_NAVY, text_hex=C_WHITE, font_name=font_name, font_size=9.2, bold=True,
    )
    add_text(
        slide, 2.34, 6.30, 10.35, 0.48,
        "PRD安全需求基线注入  →  STRIDE威胁建模与架构签审  →  统一安全SDK + IDE实时防错  →  大幅压降测试与生产期漏洞修复成本",
        font_name=font_name, font_size=10.2, bold=True, color_hex=C_TEXT_MAIN, valign=MSO_ANCHOR.MIDDLE,
    )


def build_slide_05_supply_chain(prs, font_name):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_chrome(
        slide,
        "04",
        "供应链筑底：代码托管安全与软件供应链梳理盘点",
        "管住源码仓库权限与凭据防泄密入口，构建“全语言依赖+容器层”SBOM动态账本，让未知0day爆发时可秒级精准定界",
        font_name,
    )

    # 上半部分：左右双大卡
    # 左：代码托管安全管控
    add_round_rect(slide, 0.50, 1.18, 6.05, 3.06, fill_hex="F4F8FD", line_hex="C3DAF4")
    add_rect(slide, 0.50, 1.18, 6.05, 0.06, fill_hex=C_NAVY)
    add_text(
        slide, 0.68, 1.32, 4.00, 0.28, "01 代码托管安全与防泄密管控",
        font_name=font_name, font_size=12.0, bold=True, color_hex=C_NAVY,
    )
    add_pill(
        slide, 5.10, 1.31, 1.30, 0.26, "源码入口守门",
        fill_hex="EBF3FC", text_hex=C_NAVY, font_name=font_name, font_size=8.4, bold=True, line_hex="BFDBFE",
    )

    scm_items = [
        ("分支保护与双签评审机制",
         "主干分支(main/release)严禁强制推送与直推，强制MR双人评审(含安全敏感目录Owner审批)与CI卡点全部绿灯方可合并。"),
        ("全链路AK/SK密钥防泄密拦截",
         "Pre-commit客户端钩子 + Git服务端Push Hook双层检测硬编码密钥、私钥证书与数据库连接串，发现即硬拦截并告警轮换。"),
        ("最小权限IAM与异常下载审计",
         "代码仓对接统一身份(SSO/OIDC)按项目组最小授权，离职实时回收；监控异常时段批量Clone/导出行为防源码外泄。"),
    ]
    sy = 1.68
    for st, sd in scm_items:
        add_round_rect(slide, 0.68, sy, 5.69, 0.78, fill_hex=C_WHITE, line_hex="D3E3F8")
        add_text(slide, 0.82, sy + 0.07, 5.40, 0.22, f"■  {st}", font_name=font_name, font_size=9.8, bold=True, color_hex=C_TEXT_MAIN)
        add_text(slide, 0.82, sy + 0.30, 5.40, 0.44, sd, font_name=font_name, font_size=8.4, bold=False, color_hex=C_TEXT_MUTED, line_spacing=1.18)
        sy += 0.84

    # 右：软件供应链梳理与SBOM盘点
    add_round_rect(slide, 6.78, 1.18, 6.05, 3.06, fill_hex="EEF8FD", line_hex="CAE8F7")
    add_rect(slide, 6.78, 1.18, 6.05, 0.06, fill_hex=C_CYAN)
    add_text(
        slide, 6.96, 1.32, 4.10, 0.28, "02 软件供应链梳理与SBOM盘点",
        font_name=font_name, font_size=12.0, bold=True, color_hex=C_CYAN,
    )
    add_pill(
        slide, 11.38, 1.31, 1.30, 0.26, "组件资产透明",
        fill_hex="E0F2FE", text_hex=C_CYAN, font_name=font_name, font_size=8.4, bold=True, line_hex="BAE6FD",
    )

    sbom_items = [
        ("全语言传递依赖与容器镜像层递归解析",
         "解析Maven/Gradle/npm/PyPI/GoMod/C++直接与间接依赖，联合基础镜像OS包(RPM/DPKG/APK)，消除“幽灵依赖”。"),
        ("CycloneDX / SPDX 标准SBOM资产台账",
         "自动生成标准SBOM清单并关联“业务系统—代码仓—构建制品—镜像Digest—责任人”，彻底告别Excel人工盘点。"),
        ("私服代理管控与投毒/许可证阻断",
         "严禁研发机直连公网拉包，统一经由制品私服代理缓存；自动封禁已知投毒包(Typosquatting)、已停止维护及GPL强传染组件。"),
    ]
    sy = 1.68
    for st, sd in sbom_items:
        add_round_rect(slide, 6.96, sy, 5.69, 0.78, fill_hex=C_WHITE, line_hex="BAE6FD")
        add_text(slide, 7.10, sy + 0.07, 5.40, 0.22, f"■  {st}", font_name=font_name, font_size=9.8, bold=True, color_hex=C_TEXT_MAIN)
        add_text(slide, 7.10, sy + 0.30, 5.40, 0.44, sd, font_name=font_name, font_size=8.4, bold=False, color_hex=C_TEXT_MUTED, line_spacing=1.18)
        sy += 0.84

    # 中部：五步自动化流水线卡点链
    add_round_rect(slide, 0.50, 4.36, 12.33, 1.34, fill_hex="F8FAFC", line_hex=C_BORDER)
    add_section_header_bar(slide, 0.68, 4.44, "代码托管与供应链五步自动化卡点流", font_name, bar_hex=C_GREEN)

    steps_5 = [
        ("01 提交防泄密", "Gitleaks/TruffleHog\nPush前密钥秒级拦截", C_NAVY),
        ("02 依赖与镜像解析", "Syft/OpenSCA\n递归提取依赖与OS层", C_CYAN),
        ("03 私服制品准入", "Nexus/Harbor代理\n隔离公网投毒与脏包", "0369A1"),
        ("04 漏洞与许可阻断", "高危CVE/GPL协议\n不满足策略阻断构建", C_GREEN),
        ("05 SBOM入库建账", "Dependency-Track\n秒级响应0day精准定界", C_SLATE_DEEP),
    ]
    px = 0.68
    for idx_i, (st_t, st_d, st_c) in enumerate(steps_5):
        add_round_rect(slide, px, 4.78, 2.18, 0.80, fill_hex=C_WHITE, line_hex="CBD5E1")
        add_rect(slide, px, 4.78, 2.18, 0.05, fill_hex=st_c)
        add_text(slide, px + 0.08, 4.86, 2.02, 0.24, st_t, font_name=font_name, font_size=9.4, bold=True, color_hex=st_c, align=PP_ALIGN.CENTER)
        add_text(slide, px + 0.08, 5.10, 2.02, 0.44, st_d, font_name=font_name, font_size=8.1, bold=False, color_hex=C_TEXT_MUTED, align=PP_ALIGN.CENTER, line_spacing=1.15)
        if idx_i < 4:
            add_arrow_line(slide, px + 2.18, 5.18, px + 2.45, 5.18, color_hex=st_c, width_pt=1.5)
        px += 2.45

    # 底部双栏：产品能力 + Gate G2红线
    add_round_rect(slide, 0.50, 5.82, 6.80, 1.06, fill_hex=C_WHITE, line_hex=C_BORDER_CARD)
    add_pill(slide, 0.66, 5.94, 1.48, 0.26, "核心产品与技术栈", fill_hex=C_NAVY, text_hex=C_WHITE, font_name=font_name, font_size=8.6, bold=True)
    add_text(
        slide, 0.66, 6.26, 6.48, 0.54,
        "• 代码托管与防泄密：GitLab EE / Gitee企业版 / Gitleaks / TruffleHog\n• 制品与SBOM治理：Nexus / Harbor / Syft / Dependency-Track / OpenSCA / Snyk",
        font_name=font_name, font_size=8.6, bold=False, color_hex=C_TEXT_BODY, line_spacing=1.25,
    )

    add_round_rect(slide, 7.46, 5.82, 5.37, 1.06, fill_hex="FFFBF2", line_hex="F5D7A1")
    add_pill(slide, 7.62, 5.94, 1.66, 0.26, "Gate G2 供应链准出红线", fill_hex=C_ORANGE, text_hex=C_WHITE, font_name=font_name, font_size=8.6, bold=True)
    add_text(
        slide, 7.62, 6.26, 5.05, 0.54,
        "1. 源码硬编码密钥/私钥 0 容忍；  2. 核心应用 SBOM 覆盖率 100%；\n3. 恶意投毒组件、未经审批强传染开源协议及在野极危依赖强制阻断构建。",
        font_name=font_name, font_size=8.6, bold=False, color_hex=C_TEXT_MAIN, line_spacing=1.25,
    )


def build_slide_06_scan_audit(prs, font_name):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_chrome(
        slide,
        "05",
        "纵深检测：多引擎安全扫描与代码安全审计体系",
        "按CI/CD流水线节奏分层触发“静态+成分+动态+人工”四大检测防线，并以函数可达性验证解决误报痛点",
        font_name,
    )

    # 顶部：CI/CD 分层触发策略条
    add_round_rect(slide, 0.50, 1.16, 12.33, 0.84, fill_hex="F8FAFC", line_hex=C_BORDER)
    add_pill(slide, 0.64, 1.24, 1.78, 0.26, "CI/CD 分层触发节奏", fill_hex=C_NAVY, text_hex=C_WHITE, font_name=font_name, font_size=8.8, bold=True)
    add_text(slide, 2.52, 1.24, 9.50, 0.26, "兼顾研发迭代效率与检测深度：轻量增量秒级卡点，全量深度夜间/测试期执行", font_name=font_name, font_size=9.0, bold=False, color_hex=C_TEXT_MUTED, valign=MSO_ANCHOR.MIDDLE)

    triggers = [
        ("PR / MR 增量提交", "秒~分钟级 · 增量SAST+密钥+新增依赖", C_NAVY, "EFF6FF"),
        ("日常 CI / 夜间全量构建", "分钟级 · 全量SAST+SCA+镜像+IaC扫描", C_CYAN, "ECFEFF"),
        ("测试环境联调部署", "小时级 · 灰盒IAST插桩 + DAST/API自动化", C_GREEN, "EEF9F3"),
        ("重大版本 / 核心业务上线", "专项深度 · 专家人工代码审计与渗透测试", C_SLATE_DEEP, "F1F5F9"),
    ]
    tx = 0.64
    for idx_t, (tt, td, tc, tbg) in enumerate(triggers):
        add_round_rect(slide, tx, 1.56, 2.84, 0.36, fill_hex=tbg, line_hex="CBD5E1")
        add_text(slide, tx + 0.08, 1.58, 2.68, 0.32, f"{tt}｜{td.split('·')[0].strip()}", font_name=font_name, font_size=8.4, bold=True, color_hex=tc, valign=MSO_ANCHOR.MIDDLE)
        if idx_t < 3:
            add_arrow_line(slide, tx + 2.84, 1.74, tx + 3.06, 1.74, color_hex=tc, width_pt=1.3)
        tx += 3.06

    # 中部：四大引擎纵深矩阵
    engines = [
        ("01", "SAST 静态安全扫描", "源码级缺陷深挖", C_NAVY, "F1F6FD", "D3E3F8", "DBEAFE",
         "• 引擎原理：基于AST抽象语法树、控制流与跨函数污点数据流追踪。\n• 重点检出：SQL/命令注入、反序列化、SSRF、路径穿越、XSS与硬编码凭证。\n• 增量卡点：支持Diff级精准扫描，只拦截本次提交新引入风险。",
         "Semgrep / CodeQL / SonarQube / Checkmarx / 奇安信代码卫士"),
        ("02", "SCA 成分与容器扫描", "供应链与镜像体检", C_CYAN, "EEF8FD", "CAE8F7", "E0F2FE",
         "• 引擎原理：解析Lock文件、字节码特征与容器镜像各Layer层软件包。\n• 可达性分析：判断漏洞函数是否在业务调用链中真实可达，过滤“引入但未调用”噪音。\n• 合规核验：同步审计开源许可证风险与基础镜像CVE。",
         "Trivy / Grype / Dependency-Track / OpenSCA / Snyk"),
        ("03", "IAST / DAST 动态与API检测", "运行时灰盒与接口验证", C_GREEN, "EEF9F3", "C6EBD8", "DCFAE8",
         "• 灰盒IAST：测试环境挂载Agent插桩，随功能测试流量实时捕捉真实执行栈与源码行号，极低误报。\n• 黑盒DAST/API：对接Swagger/OpenAPI契约自动探测未授权访问、越权与敏感数据泄露。",
         "洞态IAST / OWASP ZAP / Nuclei / X-Ray / 自动化API扫描"),
        ("04", "人工深度代码安全审计", "复杂业务逻辑防线", C_SLATE_DEEP, "F1F5F9", "CBD5E1", "E2E8F0",
         "• 审计聚焦：自动化工具难以识别的垂直/水平越权(IDOR)、支付与状态机绕过、并发竞态与国密算法误用。\n• 审计闭环：建立高敏模块审计Checklist，将人工发现的高频逻辑缺陷沉淀为自动化规则。",
         "安全专家审计Checklist + 自定义AST规则模板 + PoC回归脚本"),
    ]
    ex = 0.50
    for num, e_title, e_sub, col, bg, bdr, wm_col, body, prods in engines:
        add_round_rect(slide, ex, 2.12, 2.96, 3.84, fill_hex=bg, line_hex=bdr)
        add_rect(slide, ex, 2.12, 2.96, 0.06, fill_hex=col)
        add_text(slide, ex + 2.15, 2.20, 0.70, 0.44, num, font_name=font_name, font_size=24.0, bold=True, color_hex=wm_col, align=PP_ALIGN.RIGHT)
        add_text(slide, ex + 0.14, 2.24, 2.10, 0.28, e_title, font_name=font_name, font_size=11.0, bold=True, color_hex=col)
        add_text(slide, ex + 0.14, 2.52, 2.10, 0.22, e_sub, font_name=font_name, font_size=8.6, bold=False, color_hex=C_TEXT_MUTED)

        add_round_rect(slide, ex + 0.12, 2.82, 2.72, 2.34, fill_hex=C_WHITE, line_hex=bdr)
        add_text(slide, ex + 0.22, 2.92, 2.52, 2.14, body, font_name=font_name, font_size=8.4, bold=False, color_hex=C_TEXT_BODY, line_spacing=1.24)

        add_round_rect(slide, ex + 0.12, 5.24, 2.72, 0.62, fill_hex=C_WHITE, line_hex=bdr)
        add_text(slide, ex + 0.20, 5.28, 2.56, 0.18, "推荐产品/开源生态：", font_name=font_name, font_size=7.8, bold=True, color_hex=col)
        add_text(slide, ex + 0.20, 5.47, 2.56, 0.36, prods, font_name=font_name, font_size=7.9, bold=False, color_hex=C_TEXT_MUTED, line_spacing=1.12)
        ex += 3.12

    # 底部：智能降噪与卡点策略条
    add_round_rect(slide, 0.50, 6.08, 6.45, 0.80, fill_hex="EFF6FF", line_hex="BFDBFE")
    add_pill(slide, 0.64, 6.19, 1.54, 0.26, "多引擎去重与降噪", fill_hex=C_NAVY, text_hex=C_WHITE, font_name=font_name, font_size=8.6, bold=True)
    add_text(
        slide, 0.64, 6.48, 6.18, 0.34,
        "SAST污点栈 + SCA函数可达性 + IAST运行栈交叉验真 → 统一去重归并，误报噪音压降 ≥70%",
        font_name=font_name, font_size=8.7, bold=True, color_hex=C_TEXT_MAIN, valign=MSO_ANCHOR.MIDDLE,
    )

    add_round_rect(slide, 7.11, 6.08, 5.72, 0.80, fill_hex="FFFBF2", line_hex="F5D7A1")
    add_pill(slide, 7.25, 6.19, 1.56, 0.26, "Gate G3 扫描准出红线", fill_hex=C_ORANGE, text_hex=C_WHITE, font_name=font_name, font_size=8.6, bold=True)
    add_text(
        slide, 7.25, 6.48, 5.44, 0.34,
        "增量极/高危漏洞自动阻断Merge与发布；历史存量按风险定级与SLA纳入迭代排期消缺",
        font_name=font_name, font_size=8.7, bold=True, color_hex=C_TEXT_MAIN, valign=MSO_ANCHOR.MIDDLE,
    )


def build_slide_07_fix_governance(prs, font_name):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_chrome(
        slide,
        "06",
        "闭环消缺：漏洞分级修复、工单治理与豁免管控",
        "打破“唯CVSS论”，基于资产暴露面与利用态势精准定级SLA，打通ASOC→ITSM双向工单闭环与带补偿条件的豁免治理",
        font_name,
    )

    # 顶部：智能风险定级模型
    add_round_rect(slide, 0.50, 1.16, 12.33, 1.56, fill_hex="F8FAFC", line_hex=C_BORDER)
    add_section_header_bar(
        slide, 0.68, 1.24, "智能风险定级模型（Priority = 漏洞本身 × 利用态势 × 资产暴露面 × 可达性）",
        font_name, badge_text="精准定级 · 拒绝一刀切", badge_x=10.75, badge_w=1.90,
    )

    slas = [
        ("P0 极危 / 在野利用", "24 小时内修复/止血", "CISA KEV/PoC公开 + 公网暴露 + 可达", C_RED, "FFF1F2", "FECDD3"),
        ("P1 高危风险", "7 天内闭环修复", "高CVSS + 关键业务/高敏数据 + 核心链路", C_ORANGE_BRT, "FFF7ED", "FED7AA"),
        ("P2 中危风险", "30 天内迭代消缺", "内网隔离系统或需复杂前置利用条件", C_NAVY, "EFF6FF", "BFDBFE"),
        ("P3 低危 / 优化项", "90 天内统筹治理", "不可达依赖或仅限信息泄露/加固建议", C_TEXT_MUTED, "F1F5F9", "CBD5E1"),
    ]
    sx = 0.68
    for st, sla, s_desc, col, bg, bdr in slas:
        add_round_rect(slide, sx, 1.60, 2.86, 1.00, fill_hex=C_WHITE, line_hex=bdr)
        add_pill(slide, sx + 0.12, 1.68, 1.52, 0.24, st, fill_hex=bg, text_hex=col, font_name=font_name, font_size=8.3, bold=True, line_hex=bdr)
        add_text(slide, sx + 0.12, 1.98, 2.62, 0.26, sla, font_name=font_name, font_size=11.0, bold=True, color_hex=col)
        add_text(slide, sx + 0.12, 2.26, 2.62, 0.28, s_desc, font_name=font_name, font_size=8.0, bold=False, color_hex=C_TEXT_MUTED)
        sx += 3.03

    # 中部双栏：自动化修复闭环 vs 风险豁免管控
    # 左：自动化修复闭环
    add_round_rect(slide, 0.50, 2.84, 6.08, 2.20, fill_hex=C_WHITE, line_hex=C_BORDER_CARD)
    add_rect(slide, 0.50, 2.84, 6.08, 0.055, fill_hex=C_NAVY)
    add_text(slide, 0.68, 2.96, 4.20, 0.26, "自动化派单、AI辅助修复与复测闭环", font_name=font_name, font_size=11.0, bold=True, color_hex=C_NAVY)
    add_pill(slide, 5.10, 2.96, 1.32, 0.24, "工单双向驱动", fill_hex="EFF6FF", text_hex=C_NAVY, font_name=font_name, font_size=8.2, bold=True)
    add_text(
        slide, 0.68, 3.30, 5.72, 1.66,
        "1. ASOC 聚合去重：将多引擎检出的同源缺陷聚合为唯一治理单，避免同一问题反复派单。\n"
        "2. Git Blame + CMDB 自动定人：精准识别代码最近提交者与系统Owner，直连Jira/飞书/禅道建单。\n"
        "3. AI 修复建议与一键PR：附带漏洞PoC复现路径、最小安全升级版本及AI生成的修复Diff补丁。\n"
        "4. 自动复测销项：研发提交Fix PR后自动触发回归扫描，验证通过即双向回写ITSM关闭工单。",
        font_name=font_name, font_size=8.7, bold=False, color_hex=C_TEXT_BODY, line_spacing=1.34,
    )

    # 右：风险豁免与补偿机制
    add_round_rect(slide, 6.75, 2.84, 6.08, 2.20, fill_hex="FFFBF2", line_hex="F5D7A1")
    add_rect(slide, 6.75, 2.84, 6.08, 0.055, fill_hex=C_ORANGE)
    add_text(slide, 6.93, 2.96, 4.20, 0.26, "风险豁免审批与强制补偿控制机制", font_name=font_name, font_size=11.0, bold=True, color_hex=C_ORANGE)
    add_pill(slide, 11.35, 2.96, 1.32, 0.24, "严禁永久挂起", fill_hex="FEF4E4", text_hex=C_ORANGE, font_name=font_name, font_size=8.2, bold=True)
    add_text(
        slide, 6.93, 3.30, 5.72, 1.66,
        "1. 严格审批门限：误报/架构暂不可改需提交证据链，由业务负责人 + 安全团队双签审批生效。\n"
        "2. 强制补偿控制：临时豁免必须绑定至少一项运行态补偿（WAF虚拟补丁、RASP热阻断或网络微隔离）。\n"
        "3. 到期自动唤醒：豁免有效期严格限制30~90天，到期前7天自动预警，超期未治自动恢复卡点拦截。\n"
        "4. 豁免台账审计：高危豁免率纳入部门季度安全治理合规看板，防止“借豁免绕过卡点”。",
        font_name=font_name, font_size=8.7, bold=False, color_hex=C_TEXT_BODY, line_spacing=1.34,
    )

    # 底部：修复治理时序与产品能力度量
    add_round_rect(slide, 0.50, 5.16, 12.33, 1.72, fill_hex="F8FAFC", line_hex=C_BORDER)
    add_pill(slide, 0.66, 5.26, 1.44, 0.26, "全流程治理时间线", fill_hex=C_GREEN, text_hex=C_WHITE, font_name=font_name, font_size=8.6, bold=True)
    add_text(slide, 2.20, 5.26, 4.80, 0.26, "从检出汇聚到复盘消缺的端到端闭环流转", font_name=font_name, font_size=9.2, bold=True, color_hex=C_TEXT_MAIN, valign=MSO_ANCHOR.MIDDLE)

    # 左侧5步时间线
    tl = [
        ("T0 检出汇聚", "多引擎告警入ASOC去重", C_NAVY),
        ("T1 智能定级", "结合EPSS/暴露面定P0~P3", C_CYAN),
        ("T2 自动派单", "Git Blame定人推ITSM", "0369A1"),
        ("T3 修复复测", "Fix PR触发回归验证销项", C_GREEN),
        ("T4 复盘度量", "超期升级督办与缺陷反哺", C_SLATE_DEEP),
    ]
    ty = 5.58
    for idx_l, (t_tag, t_txt, t_col) in enumerate(tl):
        col_x = 0.66 if idx_l < 3 else 3.74
        row_y = 5.60 + (idx_l % 3) * 0.41 if idx_l < 3 else 5.60 + (idx_l - 3) * 0.48
        add_pill(slide, col_x, row_y, 1.10, 0.30, t_tag, fill_hex=t_col, text_hex=C_WHITE, font_name=font_name, font_size=8.0, bold=True)
        add_text(slide, col_x + 1.16, row_y, 1.85, 0.30, t_txt, font_name=font_name, font_size=8.3, bold=False, color_hex=C_TEXT_BODY, valign=MSO_ANCHOR.MIDDLE)

    # 右侧3张能力与度量卡
    cards_r = [
        ("01 ASOC 编排平台", "DefectDojo / 商业ASOC\n统一资产与漏洞数据底座", C_NAVY, 6.86),
        ("02 ITSM 双向连接器", "Jira / 飞书审批 / 钉钉 / 禅道\n状态回调与SLA超时自动升级", C_CYAN, 8.86),
        ("03 研发度量化考核", "按时修复率 / MTTR / 复发率\n纳入产研团队效能与安全OKR", C_GREEN, 10.86),
    ]
    for ct, cd, cc, cx_r in cards_r:
        add_round_rect(slide, cx_r, 5.28, 1.86, 1.48, fill_hex=C_WHITE, line_hex="CBD5E1")
        add_rect(slide, cx_r, 5.28, 1.86, 0.05, fill_hex=cc)
        add_text(slide, cx_r + 0.10, 5.40, 1.66, 0.26, ct, font_name=font_name, font_size=9.2, bold=True, color_hex=cc)
        add_text(slide, cx_r + 0.10, 5.70, 1.66, 0.96, cd, font_name=font_name, font_size=8.2, bold=False, color_hex=C_TEXT_MUTED, line_spacing=1.24)


def build_slide_08_release_runtime(prs, font_name):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_chrome(
        slide,
        "07",
        "准出卡点与运行治理：安全发布门禁与运行环境漏洞治理",
        "严把上线前“制品签名+K8s准入验签”最后一道防线，结合运行态暴露面体检、有毒组合识别与热修兜底，构筑生产闭环",
        font_name,
    )

    # 左大柱：安全发布门禁 Gate G5
    add_round_rect(slide, 0.50, 1.18, 6.06, 4.78, fill_hex="F1F6FD", line_hex="C3DAF4")
    add_rect(slide, 0.50, 1.18, 6.06, 0.07, fill_hex=C_NAVY)
    add_text(slide, 0.68, 1.32, 3.80, 0.28, "01 安全发布与可信准出（Gate G5）", font_name=font_name, font_size=12.5, bold=True, color_hex=C_NAVY)
    add_pill(slide, 5.00, 1.32, 1.40, 0.26, "不可绕过门禁", fill_hex=C_NAVY, text_hex=C_WHITE, font_name=font_name, font_size=8.4, bold=True)

    g5_cards = [
        ("1. 发布准出合规清单自动化核验",
         "发布流水线自动校验前置SAST/SCA/镜像/IAST扫描全覆盖、无超期未治P0/P1漏洞、临时豁免均具备双签审批与补偿规则。"),
        ("2. 制品可信签名与 K8s 准入强验签",
         "基于 Cosign / Notary 对通过门禁的镜像签名并绑定SLSA构建溯源证明；K8s集群部署 OPA Gatekeeper / Kyverno，未签名或被篡改镜像禁止拉起。"),
        ("3. IaC 配置基线卡点与灰度秒级回滚",
         "上线前扫描 Dockerfile/Helm/Terraform 特权容器、宿主机挂载与明文密钥；生产采用蓝绿/金丝雀发布，结合健康探针与异常指标自动秒级回滚。"),
    ]
    gy = 1.72
    for gt, gd in g5_cards:
        add_round_rect(slide, 0.68, gy, 5.70, 1.18, fill_hex=C_WHITE, line_hex="D3E3F8")
        add_text(slide, 0.84, gy + 0.10, 5.38, 0.24, gt, font_name=font_name, font_size=10.2, bold=True, color_hex=C_TEXT_MAIN)
        add_text(slide, 0.84, gy + 0.38, 5.38, 0.74, gd, font_name=font_name, font_size=8.6, bold=False, color_hex=C_TEXT_MUTED, line_spacing=1.22)
        gy += 1.26

    add_pill(
        slide, 0.68, 5.54, 5.70, 0.30,
        "产品能力：Jenkins/GitLab门禁 · Harbor制品库 · Cosign/SLSA · OPA Gatekeeper / Kyverno",
        fill_hex=C_WHITE, text_hex=C_NAVY, font_name=font_name, font_size=8.3, bold=True, line_hex="BFDBFE",
    )

    # 右大柱：运行环境漏洞检查与治理 Gate G6
    add_round_rect(slide, 6.77, 1.18, 6.06, 4.78, fill_hex="EEF9F3", line_hex="C6EBD8")
    add_rect(slide, 6.77, 1.18, 6.06, 0.07, fill_hex=C_GREEN)
    add_text(slide, 6.95, 1.32, 3.90, 0.28, "02 运行环境漏洞检查与治理（Gate G6）", font_name=font_name, font_size=12.5, bold=True, color_hex=C_GREEN)
    add_pill(slide, 11.27, 1.32, 1.40, 0.26, "生产态纵深兜底", fill_hex=C_GREEN, text_hex=C_WHITE, font_name=font_name, font_size=8.4, bold=True)

    g6_cards = [
        ("1. 全域运行资产与暴露面持续体检",
         "融合云API、Agent与无代理指纹采集，全面盘点主机、K8s、数据库、Web与裸露API；持续收敛SSH/RDP/Redis/DB公网高危端口与弱口令。"),
        ("2. 多维漏洞基线扫描与“有毒组合”识别",
         "持续执行OS/软件漏洞扫描与CIS/等保基线核查，自动关联“外网暴露端口 + 可利用高危漏洞 + 高敏数据/特权权限”有毒组合主机并优先处置。"),
        ("3. 自动化热修补丁与运行时防护兜底",
         "主机侧通过 Ansible 批量下发补丁并支持快照一键回滚；无法立即停机重启的系统，启用 RASP 内存热补丁与云WAF规则阻断在野攻击。"),
    ]
    gy = 1.72
    for gt, gd in g6_cards:
        add_round_rect(slide, 6.95, gy, 5.70, 1.18, fill_hex=C_WHITE, line_hex="C6EBD8")
        add_text(slide, 7.11, gy + 0.10, 5.38, 0.24, gt, font_name=font_name, font_size=10.2, bold=True, color_hex=C_TEXT_MAIN)
        add_text(slide, 7.11, gy + 0.38, 5.38, 0.74, gd, font_name=font_name, font_size=8.6, bold=False, color_hex=C_TEXT_MUTED, line_spacing=1.22)
        gy += 1.26

    add_pill(
        slide, 6.95, 5.54, 5.70, 0.30,
        "产品能力：CNAPP/CWPP · HIDS/EDR · EASM暴露面治理 · Ansible自动修复 · RASP/WAF",
        fill_hex=C_WHITE, text_hex=C_GREEN, font_name=font_name, font_size=8.3, bold=True, line_hex="BBF7D0",
    )

    # 底部通栏：运行态反哺研发态闭环
    add_round_rect(slide, 0.50, 6.10, 12.33, 0.78, fill_hex="FFFBF2", line_hex="F5D7A1")
    add_pill(
        slide, 0.66, 6.29, 1.78, 0.38, "运行反哺研发闭环",
        fill_hex=C_ORANGE, text_hex=C_WHITE, font_name=font_name, font_size=9.2, bold=True,
    )
    add_text(
        slide, 2.56, 6.20, 10.12, 0.58,
        "生产发现运行态漏洞或镜像漂移 → 通过容器镜像 Digest / SBOM 自动反向溯源至 Git 代码仓与提交责任人 →\n自动派发研发根因修复单并固化至 SDL 上游扫描卡点，彻底杜绝“生产打完补丁，下次发版又被旧镜像覆盖”",
        font_name=font_name, font_size=9.2, bold=True, color_hex=C_TEXT_MAIN, line_spacing=1.24, valign=MSO_ANCHOR.MIDDLE,
    )


def build_slide_09_os_vuln_governance(prs, font_name):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_chrome(
        slide,
        "08",
        "操作系统层漏洞治理：黄金镜像、精准排障与零停机热修",
        "覆盖 Linux / Windows / 信创 OS 全生命周期，解决 Backport 误报、核心主机不敢重启与 EOL 停服系统三大难题",
        font_name,
    )

    cols = [
        ("01", "OS 源头左移与精准体检", "黄金镜像 · OVAL比对 · 基线防漂移", C_NAVY, "F1F6FD", "D3E3F8", "DBEAFE",
         [("1", "黄金基础镜像与月度滚动重建",
           "统一维护安全加固后的 Linux / Windows / 信创 OS（麒麟/统信/OpenEuler）装机模板与精简容器基镜像，按月刷新补丁，杜绝“装机即带洞”。"),
          ("2", "OVAL 精准比对消除 Backport 误报",
           "通过 Agent/无代理采集精确内核与 RPM/DEB 包小版本，精准匹配 RHSA/OVAL 与信创安全公告，彻底消除常规漏扫导致的 Backport 假阳性。"),
          ("3", "CIS / 等保安全基线自动核查",
           "持续核查 SSH 禁 root 直登、口令复杂度、SUID 危险文件、ASLR/SELinux 启用及审计日志留存，发现配置漂移自动告警或基线自愈。")],
         "源头目标：新建主机/容器基镜像高危 OS 漏洞 0 引入"),
        ("02", "分级修复与零停机内核热修", "kpatch热补丁 · 离线私服 · 快照回滚", C_CYAN, "EEF8FD", "CAE8F7", "E0F2FE",
         [("1", "核心业务零停机内核热补丁",
           "对不可重启的数据库与核心交易主机，启用 kpatch / Livepatch / OpenEuler syscare 在线热修内核提权与远程高危 CVE，实现业务零中断。"),
          ("2", "离线补丁私服与 Ansible 灰度批修",
           "内网自建 YUM/APT/WSUS 与信创补丁私服，通过 Ansible/SaltStack 按业务灰度分批升级 OpenSSL、OpenSSH、sudo、glibc 等高危基础软件包。"),
          ("3", "变更前快照与异常秒级回滚护栏",
           "批量修补前自动创建 LVM/云盘快照与关键配置备份，升级后自动执行业务端口与进程探活，校验异常立即触发一键回滚。")],
         "修复保障：核心主机零停机止血 · 常规补丁自动化可回滚"),
        ("03", "EOL 停服系统与纵深兜底", "遗留台账 · 微隔离 · HIDS拦截", C_GREEN, "EEF9F3", "C6EBD8", "DCFAE8",
         [("1", "停服(EOL)与遗留主机专项纳管",
           "针对 CentOS 7、Windows Server 2008 等已停止官方支持或强依赖旧库的主机建立专项风险台账，制定向信创 OS/新版系统平滑迁移计划。"),
          ("2", "东西向微隔离与特权阶梯收敛",
           "对暂不可升级的 OS 主机强制下发主机防火墙/微隔离策略，仅放通最小白名单端口，并叠加堡垒机阶梯提权（L1→L3）管控高危命令。"),
          ("3", "HIDS / EDR 运行时行为阻断",
           "在内核与系统调用层实时拦截脏牛/DirtyPipe 等内核提权、异常进程注入与反弹 Shell 行为，为无法打补丁的遗留系统构筑最后一道防线。")],
         "兜底成效：EOL 与暂不可修主机攻击暴露面收敛 ≥95%"),
    ]

    cx = 0.50
    for num, c_title, c_sub, col, bg, bdr, wm_col, items, footer in cols:
        add_round_rect(slide, cx, 1.18, 3.96, 4.92, fill_hex=bg, line_hex=bdr)
        add_text(
            slide, cx + 2.86, 1.24, 1.00, 0.58, num,
            font_name=font_name, font_size=30.0, bold=True, color_hex=wm_col, align=PP_ALIGN.RIGHT,
        )
        add_pill(
            slide, cx + 0.16, 1.28, 1.72, 0.28, f"模块 {num}",
            fill_hex=col, text_hex=C_WHITE, font_name=font_name, font_size=8.8, bold=True,
        )
        add_text(
            slide, cx + 0.16, 1.62, 3.55, 0.28, c_title,
            font_name=font_name, font_size=12.5, bold=True, color_hex=C_TEXT_MAIN,
        )
        add_text(
            slide, cx + 0.16, 1.90, 3.55, 0.22, c_sub,
            font_name=font_name, font_size=8.8, bold=False, color_hex=col,
        )

        iy = 2.22
        for idx_s, it_title, it_desc in items:
            add_round_rect(slide, cx + 0.14, iy, 3.68, 1.10, fill_hex=C_WHITE, line_hex=bdr)
            add_pill(
                slide, cx + 0.24, iy + 0.10, 0.28, 0.28, idx_s,
                fill_hex=wm_col, text_hex=col, font_name=font_name, font_size=9.2, bold=True, adj=50000,
            )
            add_text(
                slide, cx + 0.60, iy + 0.10, 3.12, 0.26, it_title,
                font_name=font_name, font_size=10.0, bold=True, color_hex=C_TEXT_MAIN, valign=MSO_ANCHOR.MIDDLE,
            )
            add_text(
                slide, cx + 0.24, iy + 0.41, 3.48, 0.64, it_desc,
                font_name=font_name, font_size=8.2, bold=False, color_hex=C_TEXT_MUTED, line_spacing=1.18,
            )
            iy += 1.18

        add_pill(
            slide, cx + 0.14, 5.76, 3.68, 0.28, footer,
            fill_hex=C_WHITE, text_hex=col, font_name=font_name, font_size=8.1, bold=True, line_hex=bdr,
        )
        cx += 4.18

    add_arrow_line(slide, 4.46, 3.60, 4.68, 3.60, color_hex=C_NAVY, width_pt=1.8)
    add_arrow_line(slide, 8.64, 3.60, 8.86, 3.60, color_hex=C_CYAN, width_pt=1.8)

    # 底部 OS 治理产品栈条
    add_round_rect(slide, 0.50, 6.22, 12.33, 0.66, fill_hex="F8FAFC", line_hex=C_BORDER)
    add_pill(
        slide, 0.64, 6.37, 1.72, 0.34, "OS层产品与技术栈",
        fill_hex=C_SLATE_DEEP, text_hex=C_WHITE, font_name=font_name, font_size=9.0, bold=True,
    )
    add_text(
        slide, 2.50, 6.30, 10.18, 0.48,
        "Packer/Harbor 黄金镜像  ·  离线 YUM/APT/WSUS/信创补丁私服  ·  OpenSCAP(OVAL)/HIDS  ·  kpatch/syscare 内核热修  ·  Ansible批修回滚  ·  微隔离",
        font_name=font_name, font_size=9.4, bold=True, color_hex=C_TEXT_MAIN, valign=MSO_ANCHOR.MIDDLE,
    )


def build_slide_09_rule_audit(prs, font_name):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_chrome(
        slide,
        "09",
        "规则治理引擎：代码质量管理与运行态安全规则持续审计",
        "推行“规则即代码 (Policy & Detection as Code)”，同步管好研发态代码质量/安全规则与运行态检测/防护规则的有效性与合规性",
        font_name,
    )

    # 顶部：DaC 全生命周期流
    add_round_rect(slide, 0.50, 1.16, 12.33, 0.86, fill_hex="F8FAFC", line_hex=C_BORDER)
    add_pill(slide, 0.64, 1.24, 2.38, 0.26, "规则即代码 (DaC) 全生命周期治理", fill_hex=C_SLATE_DEEP, text_hex=C_WHITE, font_name=font_name, font_size=8.6, bold=True)
    add_text(slide, 3.12, 1.24, 9.50, 0.26, "所有静态检查规则、门禁策略与运行态检测规则统一Git版本化管理、灰度验证、审计调优", font_name=font_name, font_size=9.0, bold=False, color_hex=C_TEXT_MUTED, valign=MSO_ANCHOR.MIDDLE)

    dac_steps = [
        ("01 规则建模", "规范/CVE转为YAML/Rego", C_NAVY),
        ("02 影子灰度", "Warn跑历史样本压误报", C_CYAN),
        ("03 审签发布", "双人Review后灰度生效", "0369A1"),
        ("04 命中审计", "周期审计TP/FP率与耗时", C_GREEN),
        ("05 调优淘汰", "下线僵尸规则防劣化", C_ORANGE),
    ]
    dx = 0.64
    for idx_d, (dt, dd, dc) in enumerate(dac_steps):
        add_round_rect(slide, dx, 1.56, 2.22, 0.38, fill_hex=C_WHITE, line_hex="CBD5E1")
        add_text(slide, dx + 0.06, 1.58, 2.10, 0.34, f"{dt}｜{dd}", font_name=font_name, font_size=7.7, bold=True, color_hex=dc, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE)
        if idx_d < 4:
            add_arrow_line(slide, dx + 2.22, 1.75, dx + 2.46, 1.75, color_hex=dc, width_pt=1.3)
        dx += 2.46

    # 中左：研发态代码质量与安全规则管理审计
    add_round_rect(slide, 0.50, 2.14, 6.06, 3.74, fill_hex="F4F8FD", line_hex="C3DAF4")
    add_rect(slide, 0.50, 2.14, 6.06, 0.06, fill_hex=C_NAVY)
    add_text(slide, 0.68, 2.26, 4.30, 0.28, "研发态：代码质量与安全规则管理审计", font_name=font_name, font_size=11.8, bold=True, color_hex=C_NAVY)
    add_pill(slide, 5.14, 2.26, 1.26, 0.25, "Quality Gate", fill_hex="EBF3FC", text_hex=C_NAVY, font_name=font_name, font_size=8.4, bold=True)

    dev_rules = [
        ("1. 分级质量门禁与差异化策略",
         "将规则划分为 Error(阻断构建)、Warn(弹窗提醒)、Info(技术债) 三级；核心支付/政务系统执行最高安全质量门禁，测试工具执行轻量阈值。"),
        ("2. 企业内部安全规范定制化规则",
         "将内部统一鉴权注解、敏感字段脱敏、日志防打印明文密码、国密算法调用规范等抽象为 Semgrep YAML / Sonar 自定义AST规则并全仓强制检查。"),
        ("3. 代码质量耦合与绕过行为 100% 审计",
         "把漏洞密度、圈复杂度、重复度纳入同一质量看板；对研发添加的 //NOSONAR、# nosec 等跳过注解实行 100% 自动抓取与安全审计，严防恶意绕过。"),
    ]
    ry = 2.64
    for rt, rd in dev_rules:
        add_round_rect(slide, 0.68, ry, 5.70, 1.02, fill_hex=C_WHITE, line_hex="D3E3F8")
        add_text(slide, 0.82, ry + 0.08, 5.42, 0.22, rt, font_name=font_name, font_size=9.8, bold=True, color_hex=C_TEXT_MAIN)
        add_text(slide, 0.82, ry + 0.34, 5.42, 0.62, rd, font_name=font_name, font_size=8.4, bold=False, color_hex=C_TEXT_MUTED, line_spacing=1.20)
        ry += 1.08

    # 中右：运行态安全检测、基线与防护规则持续审计
    add_round_rect(slide, 6.77, 2.14, 6.06, 3.74, fill_hex="EEF8FD", line_hex="CAE8F7")
    add_rect(slide, 6.77, 2.14, 6.06, 0.06, fill_hex=C_CYAN)
    add_text(slide, 6.95, 2.26, 4.30, 0.28, "运行态：安全检测与防护规则持续审计", font_name=font_name, font_size=11.8, bold=True, color_hex=C_CYAN)
    add_pill(slide, 11.41, 2.26, 1.26, 0.25, "Detection Audit", fill_hex="E0F2FE", text_hex=C_CYAN, font_name=font_name, font_size=8.4, bold=True)

    run_rules = [
        ("1. 多引擎运行规则统一纳管与映射",
         "统一管理 ModSecurity/云WAF规则、Suricata/NDR流量规则、Sigma日志检测规则、RASP钩子与主机基线规则，全部映射标准 CVE 与 ATT&CK 技战术矩阵。"),
        ("2. 规则有效性量化审计（防衰变与误报）",
         "按月自动审计每条规则的真阳性率(TP)、误报率(FP)、拦截耗时及“90天零命中僵尸规则”；高误报规则自动降级为观察模式，确保核心防护精准可靠。"),
        ("3. 规则变更审签与 AI 辅助规则生成",
         "任何生产WAF/IDS规则热更新须经“沙箱PoC验真 + 正常业务回放无误杀”方可生效；新CVE爆发时支持大模型自动生成 Nuclei / WAF / Sigma 规则草案。"),
    ]
    ry = 2.64
    for rt, rd in run_rules:
        add_round_rect(slide, 6.95, ry, 5.70, 1.02, fill_hex=C_WHITE, line_hex="BAE6FD")
        add_text(slide, 7.09, ry + 0.08, 5.42, 0.22, rt, font_name=font_name, font_size=9.8, bold=True, color_hex=C_TEXT_MAIN)
        add_text(slide, 7.09, ry + 0.34, 5.42, 0.62, rd, font_name=font_name, font_size=8.4, bold=False, color_hex=C_TEXT_MUTED, line_spacing=1.20)
        ry += 1.08

    # 底部：产品能力与规则审计KPI
    add_round_rect(slide, 0.50, 6.00, 7.20, 0.88, fill_hex=C_WHITE, line_hex=C_BORDER_CARD)
    add_pill(slide, 0.66, 6.10, 1.54, 0.25, "规则审计产品能力", fill_hex=C_NAVY, text_hex=C_WHITE, font_name=font_name, font_size=8.5, bold=True)
    add_text(
        slide, 0.66, 6.40, 6.90, 0.36,
        "SonarQube Quality Gate · Semgrep Pro · OPA引擎 · 统一DaC规则中心 · Sigma / Suricata / WAF · AI规则引擎",
        font_name=font_name, font_size=8.4, bold=False, color_hex=C_TEXT_BODY, valign=MSO_ANCHOR.MIDDLE,
    )

    add_round_rect(slide, 7.86, 6.00, 4.97, 0.88, fill_hex="EEF9F3", line_hex="BBF7D0")
    add_pill(slide, 8.02, 6.10, 1.56, 0.25, "规则治理量化KPI", fill_hex=C_GREEN, text_hex=C_WHITE, font_name=font_name, font_size=8.5, bold=True)
    add_text(
        slide, 8.02, 6.38, 4.65, 0.44,
        "核心规则误报率 < 5%  ·  绕过注解审计覆盖 100%  ·  高热CVE检测规则4小时内上线",
        font_name=font_name, font_size=8.6, bold=True, color_hex=C_GREEN, valign=MSO_ANCHOR.MIDDLE,
    )


def build_slide_10_intel_soar(prs, font_name):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_chrome(
        slide,
        "10",
        "持续运营闭环：情报遥感、攻防众测与自动化应急响应",
        "以情报遥感、红黑对抗与ASRC众测为三驾马车，构建“全网预警→秒级定界→SOAR止血→实战验防→反哺SDL”持续运营体系",
        font_name,
    )

    # 顶部：安全情报遥感与精准定界
    add_round_rect(slide, 0.50, 1.16, 12.33, 1.62, fill_hex="F8FAFC", line_hex=C_BORDER)
    add_section_header_bar(
        slide, 0.68, 1.24, "安全情报遥感与资产秒级定界（TIP × SBOM × 运行指纹）",
        font_name, badge_text="7×24 全网遥感预警", badge_x=10.85, badge_w=1.80,
    )

    intel_cards = [
        ("① 多源漏洞与舆情 7×24 遥感",
         "实时汇聚 NVD/CVE v5、CNVD/CNNVD、OSV开源库、CISA KEV、EPSS利用概率、GitHub PoC动态及主流安全媒体RSS快讯。",
         C_NAVY, "EFF6FF"),
        ("② 企业组件白名单降噪与 AI 研判",
         "内置企业高频通用组件白名单自动过滤长尾噪音；结合PoC成熟度与大模型实战研判输出“高热应急TOP榜”，直推钉钉/飞书/企微。",
         C_CYAN, "ECFEFF"),
        ("③ SBOM + 运行指纹双向秒级碰撞",
         "收到应急CVE后，秒级双向碰撞研发SBOM账本与运行态205规则组件指纹，精准输出受影响代码仓、容器镜像、主机IP与责任人。",
         C_GREEN, "EEF9F3"),
    ]
    ix = 0.68
    for idx_i, (it, idesc, ic, ibg) in enumerate(intel_cards):
        add_round_rect(slide, ix, 1.60, 3.84, 1.06, fill_hex=C_WHITE, line_hex="CBD5E1")
        add_pill(slide, ix + 0.12, 1.68, 2.38, 0.24, it, fill_hex=ibg, text_hex=ic, font_name=font_name, font_size=8.6, bold=True)
        add_text(slide, ix + 0.12, 1.98, 3.60, 0.62, idesc, font_name=font_name, font_size=8.3, bold=False, color_hex=C_TEXT_BODY, line_spacing=1.20)
        if idx_i < 2:
            add_arrow_line(slide, ix + 3.84, 2.13, ix + 4.06, 2.13, color_hex=ic, width_pt=1.5)
        ix += 4.06

    # 中部双栏：SOAR可视化应急编排 vs 发现-检测-防护三阶段协同
    add_round_rect(slide, 0.50, 2.90, 6.08, 2.02, fill_hex=C_WHITE, line_hex=C_BORDER_CARD)
    add_rect(slide, 0.50, 2.90, 6.08, 0.055, fill_hex=C_NAVY)
    add_text(slide, 0.68, 3.02, 4.10, 0.26, "SOAR 可视化应急流程编排与协同作战", font_name=font_name, font_size=11.0, bold=True, color_hex=C_NAVY)
    add_pill(slide, 5.10, 3.02, 1.32, 0.24, "一键立案响应", fill_hex="EFF6FF", text_hex=C_NAVY, font_name=font_name, font_size=8.2, bold=True)
    add_text(
        slide, 0.68, 3.34, 5.72, 1.50,
        "• 可视化编排节点：支持按角色派单、资产碰撞、暴露面扫描修复、AI规则关联与ITSM自动建单。\n"
        "• 一键拉建真实应急群：直接调用飞书/钉钉/企微OpenAPI，按业务线一键拉建作战群并实时同步战况。\n"
        "• 全流程SLA督办：作战室时间线实时推送处置进度，外部工单完结后双向回调SOAR自动结案。",
        font_name=font_name, font_size=8.6, bold=False, color_hex=C_TEXT_BODY, line_spacing=1.32,
    )

    add_round_rect(slide, 6.75, 2.90, 6.08, 2.02, fill_hex="F2FBF6", line_hex="C6EBD8")
    add_rect(slide, 6.75, 2.90, 6.08, 0.055, fill_hex=C_GREEN)
    add_text(slide, 6.93, 3.02, 4.20, 0.26, "「发现 → 检测 → 防护」三阶段实战止血", font_name=font_name, font_size=11.0, bold=True, color_hex=C_GREEN)
    add_pill(slide, 11.35, 3.02, 1.32, 0.24, "防线闭环验证", fill_hex="DCFAE8", text_hex=C_GREEN, font_name=font_name, font_size=8.2, bold=True)
    add_text(
        slide, 6.93, 3.34, 5.72, 1.50,
        "• 阶段一（发现）：自动下发 Nuclei/Python PoC 与Agent指纹核验真实暴露面，剔除未启用误报。\n"
        "• 阶段二（检测）：同步激活 Suricata IDS、Sigma日志及 AgenticSOC 自主调查，捕捉在野探测与利用。\n"
        "• 阶段三（防护）：WAF/RASP 毫秒级虚拟补丁先止血，同步督办研发升级发布并验证防护有效拦截。",
        font_name=font_name, font_size=8.6, bold=False, color_hex=C_TEXT_BODY, line_spacing=1.32,
    )

    # 底部：应急实战演进时序 + 持续运营机制
    add_round_rect(slide, 0.50, 5.04, 12.33, 1.84, fill_hex="F8FAFC", line_hex=C_BORDER)
    add_pill(slide, 0.66, 5.14, 1.88, 0.26, "典型0day应急实战时序", fill_hex=C_ORANGE_BRT, text_hex=C_WHITE, font_name=font_name, font_size=8.6, bold=True)
    add_text(slide, 2.66, 5.14, 4.30, 0.26, "以高热在野漏洞为例，24小时内完成应急止血与SDL规则固化", font_name=font_name, font_size=8.8, bold=False, color_hex=C_TEXT_MUTED, valign=MSO_ANCHOR.MIDDLE)

    timeline_rows = [
        ("T+0m", "TIP遥感捕获高热CVE与PoC，AI自动研判触发P0预警", C_RED),
        ("T+3m", "碰撞研发SBOM与运行指纹，锁定影响系统与Owner", C_ORANGE_BRT),
        ("T+10m", "SOAR拉建作战群，WAF/RASP下发虚拟补丁先止血", C_NAVY),
        ("T+2h", "研发提交升级补丁过G3/G5门禁发布，Ansible完成热修", C_CYAN),
        ("T+24h", "复盘并沉淀为SAST/SCA/IDS新规则，反哺SDL源头卡点", C_GREEN),
    ]
    ry = 5.46
    for t_tm, t_desc, t_c in timeline_rows:
        add_pill(slide, 0.66, ry, 0.72, 0.23, t_tm, fill_hex=t_c, text_hex=C_WHITE, font_name=font_name, font_size=7.8, bold=True)
        add_text(slide, 1.46, ry, 5.45, 0.23, t_desc, font_name=font_name, font_size=8.2, bold=False, color_hex=C_TEXT_BODY, valign=MSO_ANCHOR.MIDDLE)
        ry += 0.27

    op_cards = [
        ("01 情报与实战反哺", "应急与攻防发现的新PoC及绕过路径，24h内固化至SDL静态与SCA门禁规则库。", C_NAVY, 7.06),
        ("02 红黑对抗演练", "定期针对核心业务开展红黑无预告攻防对抗，实战检验暴露面收敛、拦截与MTTR。", C_CYAN, 8.98),
        ("03 ASRC 众测运营", "建设企业ASRC安全应急响应中心与白帽悬赏众测，深挖业务逻辑与未知漏洞闭环。", C_GREEN, 10.90),
    ]
    for ot, od, oc, ox in op_cards:
        add_round_rect(slide, ox, 5.16, 1.80, 1.58, fill_hex=C_WHITE, line_hex="CBD5E1")
        add_rect(slide, ox, 5.16, 1.80, 0.05, fill_hex=oc)
        add_text(slide, ox + 0.10, 5.28, 1.60, 0.26, ot, font_name=font_name, font_size=9.2, bold=True, color_hex=oc)
        add_text(slide, ox + 0.10, 5.58, 1.60, 1.06, od, font_name=font_name, font_size=8.2, bold=False, color_hex=C_TEXT_MUTED, line_spacing=1.22)


def build_slide_11_matrix_roadmap(prs, font_name):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_chrome(
        slide,
        "11",
        "全链路产品技术能力矩阵与分阶段落地路线图",
        "梳理SDL全链路（含应用代码与OS系统层）对应的卡点标准、技术能力与产品组合，并给出三阶段分步演进路线",
        font_name,
    )

    # 上半部分：精炼 7 行映射表格
    add_round_rect(slide, 0.50, 1.15, 12.33, 3.70, fill_hex=C_WHITE, line_hex="CBD5E1")
    add_rect(slide, 0.50, 1.15, 12.33, 0.36, fill_hex=C_NAVY)

    cols_meta = [
        ("SDL 治理域", 0.64, 1.94),
        ("核心卡点与准出红线", 2.62, 2.74),
        ("核心技术能力", 5.42, 2.74),
        ("代表产品 / 开源生态", 8.22, 2.64),
        ("预期治理成效", 10.92, 1.86),
    ]
    for h_txt, hx, hw in cols_meta:
        add_text(slide, hx, 1.16, hw, 0.34, h_txt, font_name=font_name, font_size=9.2, bold=True, color_hex=C_WHITE, valign=MSO_ANCHOR.MIDDLE)

    rows = [
        ("1. 需求设计 & 编码规范", "G1：安全需求/威胁建模100%评审未过不入Sprint",
         "分级安全基线库、STRIDE建模、统一安全SDK、IDE防错",
         "Jira/飞书、Threat Dragon、SonarLint、Semgrep IDE", "源头拦截≥60%设计/注入缺陷", C_NAVY),
        ("2. 代码托管 & 供应链", "G2：硬编码密钥0容忍；核心系统SBOM覆盖100%",
         "分支双签、Push前防泄密、全语言依赖与镜像解析、私服隔离",
         "GitLab、Gitleaks、Syft、Dependency-Track、Harbor", "未知0day秒级精准定界", C_CYAN),
        ("3. 安全扫描 & 深度审计", "G3：增量极/高危阻断Merge；核心模块人工审计",
         "SAST污点追踪、SCA可达性验真、灰盒IAST插桩、业务逻辑审计",
         "CodeQL、Semgrep、Trivy、洞态IAST、Nuclei、X-Ray", "跨引擎去重误报降幅≥70%", "0369A1"),
        ("4. 修复治理 & 安全发布", "G4/G5：P0 24h/P1 7d闭环；未签名镜像禁止入K8s",
         "暴露面动态定级、ITSM双向驱动、Cosign验签、OPA准入",
         "ASOC平台、Jira/飞书/禅道、Cosign、OPA/Kyverno", "杜绝高危漏洞“带病上线”", C_GREEN),
        ("5. 运行环境 & OS层治理", "G6：黄金镜像0高危引入；EOL微隔离与有毒组合清零",
         "OVAL消Backport误报、kpatch热修、Ansible回滚、RASP/WAF",
         "Packer、OpenSCAP/HIDS、kpatch/syscare、Ansible、RASP", "核心OS零停机与暴露面收敛", C_TEAL),
        ("6. 代码与运行规则审计", "规则误报率<5%；//NOSONAR 绕过注解100%审计",
         "DaC规则版本化、Error/Warn门禁、TP/FP有效率与僵尸审计",
         "SonarQube、Semgrep Pro、OPA、统一DaC规则中心", "规则持续保鲜与防恶意绕过", C_SLATE_DEEP),
        ("7. 情报应急 & 攻防众测", "7×24预警；高热0day 10m止血；常态红黑对抗与ASRC闭环",
         "TIP遥感、SBOM+OS指纹碰撞、SOAR协同、红黑演练、ASRC众测",
         "AegisOps/TIP、AgenticSOC、SOAR、攻防平台、ASRC", "高热CVE MTTR↓80%+与实战验防", C_ORANGE),
    ]
    ry = 1.51
    for idx_r, (c1, c2, c3, c4, c5, r_col) in enumerate(rows):
        row_bg = "F8FAFC" if idx_r % 2 == 1 else C_WHITE
        add_rect(slide, 0.51, ry, 12.31, 0.47, fill_hex=row_bg)
        add_rect(slide, 0.51, ry + 0.04, 0.06, 0.39, fill_hex=r_col)
        add_rect(slide, 0.51, ry + 0.468, 12.31, 0.008, fill_hex=C_BORDER)
        vals = [(c1, True, r_col), (c2, False, C_TEXT_MAIN), (c3, False, C_TEXT_BODY), (c4, False, C_TEXT_MUTED), (c5, True, r_col)]
        for (v_txt, v_b, v_c), (_, hx, hw) in zip(vals, cols_meta):
            add_text(slide, hx, ry + 0.02, hw, 0.43, v_txt, font_name=font_name, font_size=7.9, bold=v_b, color_hex=v_c, valign=MSO_ANCHOR.MIDDLE, line_spacing=1.10)
        ry += 0.475

    # 下半部分：三阶段分步落地路线图
    add_round_rect(slide, 0.50, 4.94, 12.33, 1.94, fill_hex="F8FAFC", line_hex=C_BORDER)
    add_section_header_bar(
        slide, 0.68, 5.02, "三阶段分步落地实施路线图（小步快跑 · 先立卡点 · 持续演进）",
        font_name, badge_text="12个月体系化落地", badge_x=10.90, badge_w=1.75,
    )

    phases = [
        ("Phase 1（1~3个月）", "摸底建链与核心卡点落地", C_NAVY, "F1F6FD", "BFDBFE",
         "• 盘点全部代码仓、OS主机与生产资产底数，建立SBOM与OVAL台账。\n"
         "• CI接入密钥防泄密(Gitleaks)、SAST与SCA，灰度上线增量P0硬卡点。\n"
         "• 打通ASOC与Jira/飞书双向工单闭环，跑通基础修复SLA机制。"),
        ("Phase 2（4~6个月）", "全面左移与OS/运行深化", C_CYAN, "EEF8FD", "BAE6FD",
         "• 上线安全需求基线、STRIDE建模、统一安全SDK、IDE插件与安全大使。\n"
         "• 落地Cosign签名与OPA准入发布；上线OS黄金镜像与Ansible/kpatch热修。\n"
         "• 部署CNAPP暴露面体检、EOL微隔离与DaC规则审计。"),
        ("Phase 3（7~12个月）", "情报联动与智能自治运营", C_GREEN, "EEF9F3", "BBF7D0",
         "• 打通全网TIP情报遥感 × SBOM/OS指纹秒级自动碰撞定位。\n"
         "• 落地SOAR应急作战室与三阶段止血，常态开展红黑对抗与ASRC。\n"
         "• 引入AI辅助研判、自动生成修复PR与Nuclei/Sigma检测规则。"),
    ]
    px = 0.68
    for idx_p, (p_tag, p_title, pc, pbg, pbdr, pdesc) in enumerate(phases):
        add_round_rect(slide, px, 5.36, 3.82, 1.40, fill_hex=C_WHITE, line_hex=pbdr)
        add_rect(slide, px, 5.36, 3.82, 0.055, fill_hex=pc)
        add_pill(slide, px + 0.12, 5.46, 1.38, 0.24, p_tag, fill_hex=pbg, text_hex=pc, font_name=font_name, font_size=8.2, bold=True, line_hex=pbdr)
        add_text(slide, px + 1.58, 5.46, 2.16, 0.24, p_title, font_name=font_name, font_size=9.4, bold=True, color_hex=C_TEXT_MAIN, valign=MSO_ANCHOR.MIDDLE)
        add_text(slide, px + 0.12, 5.75, 3.58, 0.96, pdesc, font_name=font_name, font_size=8.0, bold=False, color_hex=C_TEXT_BODY, line_spacing=1.20)
        if idx_p < 2:
            add_arrow_line(slide, px + 3.82, 6.06, px + 4.06, 6.06, color_hex=pc, width_pt=1.6)
        px += 4.06


def build_slide_12_closing(prs, font_name):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    for idx, (ox, oy, cx, cy, col, pts) in enumerate(COVER_RIBBONS, start=2):
        add_freeform(slide, idx, ox, oy, cx, cy, col, pts)

    add_text(
        slide, 11.22, 0.45, 1.75, 0.24, "SDL · DevSecOps",
        font_name=font_name, font_size=12.0, bold=True, color_hex=C_SLATE_DARK, valign=MSO_ANCHOR.MIDDLE,
    )
    add_text(
        slide, 11.22, 0.69, 1.75, 0.22, "全链路漏洞治理方案",
        font_name=font_name, font_size=9.5, bold=False, color_hex=C_TEXT_LIGHT, valign=MSO_ANCHOR.MIDDLE,
    )

    add_text(
        slide, 1.50, 2.75, 10.33, 0.65,
        "感谢聆听 · 请各位专家领导指导！",
        font_name=font_name, font_size=33.0, bold=True, color_hex=C_TEXT_MAIN, align=PP_ALIGN.CENTER,
    )
    add_text(
        slide, 1.80, 3.55, 9.73, 0.40,
        "以业务链路筑牢安全卡点  ·  以SDL左移防患未然  ·  构建可持续演进的漏洞治理体系",
        font_name=font_name, font_size=13.0, bold=False, color_hex=C_TEXT_MUTED, align=PP_ALIGN.CENTER,
    )

    tags = [
        ("源头左移", C_NAVY, "EFF6FF", "BFDBFE"),
        ("过程卡点", C_CYAN, "ECFEFF", "A5F3FC"),
        ("运行兜底", C_GREEN, "EEF9F3", "BBF7D0"),
        ("情报闭环", C_ORANGE, "FFFBF2", "FDE68A"),
    ]
    tx = 3.65
    for t_txt, tc, tbg, tbdr in tags:
        add_pill(
            slide, tx, 4.22, 1.38, 0.36, t_txt,
            fill_hex=tbg, text_hex=tc, font_name=font_name, font_size=10.2, bold=True, line_hex=tbdr,
        )
        tx += 1.55


def main():
    global FOOTER_TEXT, DEFAULT_VERSION
    parser = argparse.ArgumentParser(description="Generate SDL Vulnerability Governance PPTX")
    parser.add_argument("--font", default="PingFang SC", help="Font family name (default: PingFang SC)")
    parser.add_argument("--version", default=DEFAULT_VERSION, help="Version tag (default: v1.0)")
    parser.add_argument("--output", default=None, help="Output PPTX file path")
    args = parser.parse_args()

    DEFAULT_VERSION = args.version
    FOOTER_TEXT = f"{FOOTER_BASE} · {args.version}"
    output_path = args.output or os.path.join(
        DEFAULT_OUTPUT_DIR, f"{DEFAULT_BASE_NAME}_{args.version}.pptx"
    )

    prs = Presentation()
    prs.slide_width = Inches(SLIDE_W_IN)
    prs.slide_height = Inches(SLIDE_H_IN)

    build_slide_01_cover(prs, args.font)
    build_slide_02_pain_points(prs, args.font)
    build_slide_03_arch(prs, args.font)
    build_slide_04_shift_left(prs, args.font)
    build_slide_05_supply_chain(prs, args.font)
    build_slide_06_scan_audit(prs, args.font)
    build_slide_07_fix_governance(prs, args.font)
    build_slide_08_release_runtime(prs, args.font)
    build_slide_09_os_vuln_governance(prs, args.font)
    build_slide_09_rule_audit(prs, args.font)
    build_slide_10_intel_soar(prs, args.font)
    build_slide_11_matrix_roadmap(prs, args.font)
    build_slide_12_closing(prs, args.font)

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    prs.save(output_path)
    print(f"Generated {len(prs.slides)} slides -> {output_path} (font={args.font}, version={args.version})")


if __name__ == "__main__":
    main()
