#!/usr/bin/env python3
"""
基于SDL全链路卡点与安全左移的企业级漏洞治理技术方案 PPT 生成器（v2.0 极简咨询风）
特点：高留白、一页一观点、大字号提炼、去嵌套繁杂边框、Dev/Ops/Sec 三方清晰分界。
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

DEFAULT_VERSION = "v2.0"
DEFAULT_OUTPUT_DIR = "/Users/michael/Documents/ChatGPT/cve_vuln/docs"
DEFAULT_BASE_NAME = "基于SDL全链路卡点与安全左移的漏洞治理技术方案"

# 统一语义色系（极简咨询风）
C_DEV = "004B97"       # 研发侧：深海蓝
C_OPS = "0F766E"       # 运维侧：翠青绿
C_GATE = "BE123C"      # 安全卡点：正红/深玫红
C_SEC = "1E293B"       # 安全侧：深藏青
C_WARN = "D97706"      # 持续运营：琥珀橙
C_CYAN = "0284C7"      # 辅助科技蓝

C_INK = "0F172A"
C_BODY = "334155"
C_MUTED = "64748B"
C_LIGHT = "94A3B8"
C_BG_SOFT = "F8FAFC"
C_BG_ALT = "F1F5F9"
C_LINE = "E2E8F0"
C_WHITE = "FFFFFF"

A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
P_NS = "http://schemas.openxmlformats.org/presentationml/2006/main"


def rgb(hex_str):
    return RGBColor.from_string(hex_str)


def set_flat_effect(shape):
    spPr = shape._element.spPr
    for child in list(spPr):
        if etree.QName(child).localname == "effectLst":
            spPr.remove(child)
    spPr.append(etree.Element(f"{{{A_NS}}}effectLst"))


def set_round_adj(shape, adj_val=5000):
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


def apply_font_xml(run, font_name, size_pt, bold=False, color_hex=C_INK):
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


def add_rect(slide, x, y, w, h, fill_hex=None, line_hex=None, line_w_pt=0.75, dashed=False):
    sh = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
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


def add_round_rect(slide, x, y, w, h, fill_hex=None, line_hex=None, line_w_pt=0.75, adj=5000, dashed=False):
    sh = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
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
    slide, x, y, w, h, text, fill_hex, text_hex=C_WHITE,
    font_name="PingFang SC", font_size=9.5, bold=True, line_hex=None,
    align=PP_ALIGN.CENTER, adj=50000,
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
    slide, x, y, w, h, text, font_name="PingFang SC", font_size=10.5,
    bold=False, color_hex=C_INK, align=PP_ALIGN.LEFT, valign=MSO_ANCHOR.TOP,
    line_spacing=1.22, space_after_pt=0,
):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = valign
    tf.margin_left = Inches(0)
    tf.margin_right = Inches(0)
    tf.margin_top = Inches(0)
    tf.margin_bottom = Inches(0)
    for idx, line in enumerate(text.split("\n")):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = line_spacing
        if space_after_pt and idx < text.count("\n"):
            p.space_after = Pt(space_after_pt)
        r = p.add_run()
        r.text = line
        apply_font_xml(r, font_name, font_size, bold=bold, color_hex=color_hex)
    return tb


def add_arrow_line(slide, x1, y1, x2, y2, color_hex=C_DEV, width_pt=1.5, dashed=False, head=True):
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


def add_chrome(slide, idx_num, total_num, kicker, action_title, font_name, version):
    """极简咨询风页眉页脚：顶部三色细线 + Kicker + Action Title + 极简页脚."""
    # 顶部三色极细标志线
    add_rect(slide, 0.00, 0.00, 7.33, 0.05, fill_hex=C_DEV)
    add_rect(slide, 7.33, 0.00, 3.33, 0.05, fill_hex=C_OPS)
    add_rect(slide, 10.66, 0.00, 2.68, 0.05, fill_hex=C_GATE)

    # Kicker
    add_text(
        slide, 0.60, 0.20, 11.00, 0.24,
        f"{idx_num:02d}  |  {kicker}",
        font_name=font_name, font_size=9.5, bold=True, color_hex=C_DEV,
        valign=MSO_ANCHOR.MIDDLE,
    )
    # Action Title（结论式主标题）
    add_text(
        slide, 0.60, 0.45, 12.13, 0.42,
        action_title,
        font_name=font_name, font_size=21.0, bold=True, color_hex=C_INK,
        valign=MSO_ANCHOR.MIDDLE,
    )
    add_rect(slide, 0.60, 0.94, 12.13, 0.012, fill_hex=C_LINE)

    # 页脚
    add_rect(slide, 0.60, 7.00, 12.13, 0.010, fill_hex=C_LINE)
    add_text(
        slide, 0.60, 7.08, 10.20, 0.24,
        f"基于SDL全链路卡点与安全左移的漏洞治理技术方案  ·  {version}",
        font_name=font_name, font_size=8.8, bold=False, color_hex=C_LIGHT,
        valign=MSO_ANCHOR.MIDDLE,
    )
    add_text(
        slide, 11.53, 7.08, 1.20, 0.24,
        f"{idx_num:02d} / {total_num:02d}",
        font_name=font_name, font_size=9.5, bold=True, color_hex=C_DEV,
        align=PP_ALIGN.RIGHT, valign=MSO_ANCHOR.MIDDLE,
    )


def build_slide_01_cover(prs, font_name, version):
    slide = prs.slides.add_slide(prs.slide_layouts[6])

    # 左侧极简三色竖条（研发蓝 / 运维绿 / 卡点红）
    add_rect(slide, 0.00, 0.00, 0.22, 4.20, fill_hex=C_DEV)
    add_rect(slide, 0.00, 4.20, 0.22, 1.80, fill_hex=C_OPS)
    add_rect(slide, 0.00, 6.00, 0.22, 1.50, fill_hex=C_GATE)

    # 右侧极淡背景几何留白块
    add_rect(slide, 9.60, 0.00, 3.74, 7.50, fill_hex=C_BG_SOFT)
    add_rect(slide, 9.60, 0.00, 0.015, 7.50, fill_hex=C_LINE)

    # 右侧目录概览预览（让封面即呈现清晰脉络）
    add_text(
        slide, 10.05, 1.45, 2.80, 0.26, "方案核心逻辑",
        font_name=font_name, font_size=11.0, bold=True, color_hex=C_DEV,
    )
    pillars_r = [
        ("01 源头左移", "安全需求 · 编码规范 · 供应链", C_DEV),
        ("02 过程卡点", "多引擎扫描 · 修复闭环 · 验签发布", C_GATE),
        ("03 运行兜底", "暴露面治理 · 规则质量审计", C_OPS),
        ("04 持续运营", "情报遥感 · SOAR · 红黑/ASRC", C_WARN),
    ]
    py = 1.92
    for pt, pd, pc in pillars_r:
        add_round_rect(slide, 10.05, py, 2.75, 0.92, fill_hex=C_WHITE, line_hex=C_LINE)
        add_rect(slide, 10.05, py, 0.07, 0.92, fill_hex=pc)
        add_text(slide, 10.24, py + 0.14, 2.40, 0.26, pt, font_name=font_name, font_size=11.5, bold=True, color_hex=pc)
        add_text(slide, 10.24, py + 0.46, 2.40, 0.30, pd, font_name=font_name, font_size=9.2, bold=False, color_hex=C_MUTED)
        py += 1.08

    # 左侧主标题区
    add_pill(
        slide, 1.00, 1.55, 3.60, 0.34, "SDL · 全链路安全卡点技术方案",
        fill_hex="EFF6FF", text_hex=C_DEV, font_name=font_name, font_size=10.0, bold=True, line_hex="BFDBFE",
    )
    add_text(
        slide, 1.00, 2.15, 8.10, 1.45,
        "以业务链路为纲，\n构建 SDL 安全卡点与左移治理体系",
        font_name=font_name, font_size=33.0, bold=True, color_hex=C_INK, line_spacing=1.24,
    )
    add_text(
        slide, 1.00, 3.88, 7.90, 0.64,
        "研发左移防患  ·  过程刚性卡点  ·  运行纵深兜底  ·  实战持续运营",
        font_name=font_name, font_size=14.5, bold=False, color_hex=C_BODY,
    )

    add_rect(slide, 1.00, 4.90, 6.20, 0.015, fill_hex=C_LINE)
    add_text(
        slide, 1.00, 5.14, 7.80, 0.34,
        "明确划分 研发(Dev) — 运维(Ops) — 安全(Sec) 边界，落地端到端产品与工程能力",
        font_name=font_name, font_size=11.0, bold=False, color_hex=C_MUTED,
    )

    add_text(
        slide, 1.00, 6.12, 1.40, 0.36, "2026 / 12",
        font_name=font_name, font_size=16.5, bold=True, color_hex=C_SEC,
    )
    add_pill(
        slide, 2.42, 6.16, 0.72, 0.28, version,
        fill_hex="EFF6FF", text_hex=C_DEV, font_name=font_name, font_size=10.0, bold=True, line_hex="BFDBFE",
    )


def build_slide_02_why_sdl(prs, font_name, version):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(
        slide, 1, 9, "破局思路",
        "告别“事后扫漏救火”，将安全卡点嵌入研发与运维业务链路",
        font_name, version,
    )

    # 上半部分：极简左右对比（痛点 vs 破局）
    # 左：传统困境
    add_round_rect(slide, 0.60, 1.18, 5.85, 3.00, fill_hex="FFF5F5", line_hex="FECDD3")
    add_text(slide, 0.88, 1.38, 5.20, 0.32, "传统“事后救火”三大困局", font_name=font_name, font_size=14.0, bold=True, color_hex=C_GATE)
    old_pts = [
        ("01 脱离业务链路", "仅靠上线前扫描与生产救火，研发与安全各说各话。"),
        ("02 缺乏刚性卡点", "高危漏洞与弱配置常因赶工期“带病上线”。"),
        ("03 工具告警碎片化", "海量误报压垮研发，且修复后缺乏回流再犯不止。"),
    ]
    oy = 1.88
    for ot, od in old_pts:
        add_text(slide, 0.88, oy, 1.75, 0.56, ot, font_name=font_name, font_size=11.0, bold=True, color_hex=C_GATE)
        add_text(slide, 2.65, oy, 3.55, 0.56, od, font_name=font_name, font_size=10.5, bold=False, color_hex=C_BODY, line_spacing=1.24)
        oy += 0.72

    # 中间转换大箭头
    add_arrow_line(slide, 6.48, 2.68, 6.85, 2.68, color_hex=C_DEV, width_pt=2.5)

    # 右：SDL左移破局
    add_round_rect(slide, 6.88, 1.18, 5.85, 3.00, fill_hex="F0F7FF", line_hex="BFDBFE")
    add_text(slide, 7.16, 1.38, 5.20, 0.32, "SDL“左移 + 卡点”三大破局", font_name=font_name, font_size=14.0, bold=True, color_hex=C_DEV)
    new_pts = [
        ("01 沿链路定责卡点", "清晰划分开发/运维/安全边界，关键节点自动门禁。"),
        ("02 源头设计即消缺", "需求基线+威胁建模+IDE插件，敲代码前拦截60%隐患。"),
        ("03 闭环与实战反哺", "修复闭环、规则审计与红黑/ASRC经验持续反哺SDL。"),
    ]
    ny = 1.88
    for nt, nd in new_pts:
        add_text(slide, 7.16, ny, 1.75, 0.56, nt, font_name=font_name, font_size=11.0, bold=True, color_hex=C_DEV)
        add_text(slide, 8.93, ny, 3.55, 0.56, nd, font_name=font_name, font_size=10.5, bold=False, color_hex=C_BODY, line_spacing=1.24)
        ny += 0.72

    # 下半部分：缺陷修复成本阶梯图（极强说服力）
    add_round_rect(slide, 0.60, 4.42, 12.13, 2.38, fill_hex=C_BG_SOFT, line_hex=C_LINE)
    add_text(
        slide, 0.88, 4.58, 8.00, 0.30,
        "为什么必须左移？—— 漏洞修复成本随业务链路呈指数级放大",
        font_name=font_name, font_size=13.0, bold=True, color_hex=C_INK,
    )
    add_pill(
        slide, 10.45, 4.58, 2.00, 0.28, "越早拦截，综合成本越低",
        fill_hex="EFF6FF", text_hex=C_DEV, font_name=font_name, font_size=9.2, bold=True,
    )

    stages = [
        ("需求与方案设计期", "1x", "安全基线 · STRIDE建模", C_DEV, "EFF6FF"),
        ("编码与CI构建期", "5x", "安全SDK · IDE · SAST/SCA", C_CYAN, "ECFEFF"),
        ("测试验证与发布期", "15x", "IAST/DAST · 制品验签阻断", C_WARN, "FFFBEB"),
        ("生产运行与应急期", "30x", "暴露面热修 · RASP止血 · 舆情风险", C_GATE, "FFF1F2"),
    ]
    sx = 0.88
    for i, (st_name, mult, st_desc, col, bg) in enumerate(stages):
        add_round_rect(slide, sx, 5.04, 2.72, 1.54, fill_hex=C_WHITE, line_hex=C_LINE)
        add_rect(slide, sx, 5.04, 2.72, 0.06, fill_hex=col)
        add_text(slide, sx + 0.16, 5.18, 2.40, 0.26, st_name, font_name=font_name, font_size=11.0, bold=True, color_hex=C_INK)
        add_text(slide, sx + 0.16, 5.52, 2.40, 0.50, mult, font_name=font_name, font_size=28.0, bold=True, color_hex=col)
        add_text(slide, sx + 0.16, 6.14, 2.40, 0.30, st_desc, font_name=font_name, font_size=9.2, bold=False, color_hex=C_MUTED)
        if i < 3:
            add_arrow_line(slide, sx + 2.72, 5.80, sx + 2.95, 5.80, color_hex=col, width_pt=1.8)
        sx += 2.95


def build_slide_03_arch(prs, font_name, version):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(
        slide, 2, 9, "总体架构蓝图",
        "清晰划分研发(Dev)、运维(Ops)与安全(Sec)边界，植入六道刚性卡点",
        font_name, version,
    )

    # 顶部域标（简洁色条）
    add_pill(slide, 0.60, 1.08, 1.15, 0.26, "职责泳道", fill_hex=C_BG_ALT, text_hex=C_BODY, font_name=font_name, font_size=9.0, bold=True)
    add_pill(slide, 1.88, 1.08, 7.16, 0.26, "研发侧（Dev）· 需求设计 / 编码托管 / CI构建 / 缺陷修复", fill_hex="EFF6FF", text_hex=C_DEV, font_name=font_name, font_size=9.5, bold=True, line_hex="BFDBFE")
    add_pill(slide, 9.22, 1.08, 3.51, 0.26, "运维侧（Ops）· 可信发布 / 生产运行", fill_hex="ECFDF5", text_hex=C_OPS, font_name=font_name, font_size=9.5, bold=True, line_hex="99F6E4")

    cols = [
        (1.88, 1.66),
        (3.71, 1.66),
        (5.54, 1.66),
        (7.37, 1.66),
        (9.22, 1.67),
        (11.06, 1.67),
    ]

    # ========== 泳道1：业务交付主线（Dev / Ops） ==========
    add_round_rect(slide, 0.60, 1.44, 1.15, 1.04, fill_hex=C_BG_SOFT, line_hex=C_LINE)
    add_pill(slide, 0.70, 1.54, 0.95, 0.26, "研发 Dev", fill_hex=C_DEV, text_hex=C_WHITE, font_name=font_name, font_size=8.8, bold=True)
    add_pill(slide, 0.70, 1.86, 0.95, 0.26, "运维 Ops", fill_hex=C_OPS, text_hex=C_WHITE, font_name=font_name, font_size=8.8, bold=True)
    add_text(slide, 0.64, 2.18, 1.07, 0.24, "业务交付流", font_name=font_name, font_size=8.8, bold=True, color_hex=C_MUTED, align=PP_ALIGN.CENTER)

    biz = [
        ("① 需求与设计", "PRD评审 · 架构选型", C_DEV, "EFF6FF", "BFDBFE"),
        ("② 编码与托管", "IDE编码 · Git提交", C_DEV, "EFF6FF", "BFDBFE"),
        ("③ CI构建测试", "编译打包 · 联调测试", C_DEV, "EFF6FF", "BFDBFE"),
        ("④ 修复与复测", "工单改码 · 回归验证", C_DEV, "EFF6FF", "BFDBFE"),
        ("⑤ 变更与发布", "镜像入库 · 灰度上线", C_OPS, "ECFDF5", "99F6E4"),
        ("⑥ 生产运行", "主机容器 · 补丁运维", C_OPS, "ECFDF5", "99F6E4"),
    ]
    for i, ((cx, cw), (bt, bd, bc, bbg, bbdr)) in enumerate(zip(cols, biz)):
        add_round_rect(slide, cx, 1.44, cw, 1.04, fill_hex=C_WHITE, line_hex=bbdr)
        add_rect(slide, cx, 1.44, cw, 0.06, fill_hex=bc)
        add_text(slide, cx + 0.08, 1.58, cw - 0.16, 0.30, bt, font_name=font_name, font_size=10.5, bold=True, color_hex=bc, align=PP_ALIGN.CENTER)
        add_text(slide, cx + 0.08, 1.94, cw - 0.16, 0.42, bd, font_name=font_name, font_size=9.2, bold=False, color_hex=C_BODY, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE)
        if i < 5:
            nx = cols[i + 1][0]
            ac = C_OPS if i >= 3 else C_DEV
            add_arrow_line(slide, cx + cw, 1.96, nx, 1.96, color_hex=ac, width_pt=1.7)

    # ========== 泳道2（视觉核心）：安全卡点门禁带 ==========
    add_round_rect(slide, 0.60, 2.74, 1.15, 1.10, fill_hex=C_GATE)
    add_text(slide, 0.64, 2.86, 1.07, 0.28, "安全卡点", font_name=font_name, font_size=11.5, bold=True, color_hex=C_WHITE, align=PP_ALIGN.CENTER)
    add_text(slide, 0.64, 3.14, 1.07, 0.24, "未过禁行", font_name=font_name, font_size=9.0, bold=False, color_hex="FFE4E6", align=PP_ALIGN.CENTER)
    add_pill(slide, 0.72, 3.44, 0.91, 0.26, "G1 – G6", fill_hex="FFE4E6", text_hex=C_GATE, font_name=font_name, font_size=9.0, bold=True)

    add_round_rect(slide, 1.82, 2.74, 10.95, 1.10, fill_hex="FFF5F5", line_hex="FDA4AF", line_w_pt=1.0, dashed=True)

    gates = [
        ("G1 设计卡点", "缺安全需求/建模", "阻断入Sprint", C_GATE, "FFE4E6", "FDA4AF"),
        ("G2 提交卡点", "含密钥/投毒依赖", "阻断Push/MR", C_GATE, "FFE4E6", "FDA4AF"),
        ("G3 构建卡点", "增量极/高危告警", "阻断构建打包", C_GATE, "FFE4E6", "FDA4AF"),
        ("G4 消缺卡点", "超期P0/P1未治", "阻断提测发布", C_GATE, "FFE4E6", "FDA4AF"),
        ("G5 发布卡点", "未签名/OPA未过", "K8s禁止拉起", C_GATE, "FFE4E6", "FDA4AF"),
        ("G6 运行卡点", "有毒组合/在野利用", "虚拟补丁止血", C_WARN, "FEF3C7", "FCD34D"),
    ]
    for (cx, cw), (gt, gcnd, gact, gc, gbg, gbdr) in zip(cols, gates):
        add_round_rect(slide, cx, 2.83, cw, 0.92, fill_hex=C_WHITE, line_hex=gbdr)
        add_pill(slide, cx + 0.14, 2.91, cw - 0.28, 0.24, gt, fill_hex=gc, text_hex=C_WHITE, font_name=font_name, font_size=8.8, bold=True)
        add_text(slide, cx + 0.06, 3.19, cw - 0.12, 0.22, gcnd, font_name=font_name, font_size=8.4, bold=False, color_hex=C_MUTED, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE)
        add_pill(slide, cx + 0.14, 3.44, cw - 0.28, 0.24, gact, fill_hex=gbg, text_hex=gc, font_name=font_name, font_size=8.5, bold=True, line_hex=gbdr)
        mid_x = cx + cw / 2.0
        add_arrow_line(slide, mid_x, 2.83, mid_x, 2.48, color_hex=gc, width_pt=1.8)

    # ========== 泳道3：安全侧支撑与持续运营 ==========
    add_round_rect(slide, 0.60, 4.08, 1.15, 2.74, fill_hex=C_SEC)
    add_text(slide, 0.64, 4.42, 1.07, 0.30, "安全侧", font_name=font_name, font_size=12.0, bold=True, color_hex=C_WHITE, align=PP_ALIGN.CENTER)
    add_text(slide, 0.64, 4.74, 1.07, 0.24, "Sec / SecOps", font_name=font_name, font_size=8.8, bold=True, color_hex="93C5FD", align=PP_ALIGN.CENTER)
    add_text(slide, 0.64, 5.20, 1.07, 1.10, "能力赋能\n规则审计\n情报应急\n红黑/众测", font_name=font_name, font_size=9.0, bold=False, color_hex="E2E8F0", align=PP_ALIGN.CENTER, line_spacing=1.35)

    add_round_rect(slide, 1.82, 4.08, 10.95, 2.74, fill_hex=C_BG_SOFT, line_hex=C_LINE)

    # 上排 3 大能力支撑块
    sec_blocks = [
        (1.90, 3.48, "S1 源头左移与供应链底座（赋能 G1 / G2）", C_DEV,
         "• 分级安全需求基线 + STRIDE威胁建模\n• 多语言编码规范 + 统一安全SDK + IDE插件\n• Git密钥防泄密 + CycloneDX SBOM台账"),
        (5.54, 3.48, "S2 纵深检测与闭环治理（赋能 G3 / G4）", C_CYAN,
         "• SAST/SCA/IAST/DAST + 业务逻辑人工审计\n• 跨引擎去重 + 函数可达性验真（误报↓70%）\n• EPSS动态定级 + ITSM双向闭环 + 双签豁免"),
        (9.18, 3.48, "S3 可信发布与运行兜底（赋能 G5 / G6）", C_OPS,
         "• Cosign制品签名 + K8s OPA/Kyverno验签\n• CNAPP暴露面体检 + 有毒组合收敛治理\n• Ansible热修回滚 + RASP/WAF止血反哺"),
    ]
    for sx, sw, st, sc, sb in sec_blocks:
        add_round_rect(slide, sx, 4.18, sw, 1.38, fill_hex=C_WHITE, line_hex=C_LINE)
        add_rect(slide, sx, 4.18, sw, 0.055, fill_hex=sc)
        add_text(slide, sx + 0.14, 4.30, sw - 0.28, 0.26, st, font_name=font_name, font_size=9.8, bold=True, color_hex=sc)
        add_text(slide, sx + 0.14, 4.62, sw - 0.28, 0.86, sb, font_name=font_name, font_size=9.0, bold=False, color_hex=C_BODY, line_spacing=1.30)

    # 向上赋能箭头
    for cx, cw in cols:
        mid_x = cx + cw / 2.0
        add_arrow_line(slide, mid_x, 4.18, mid_x, 3.75, color_hex=C_SEC, width_pt=1.4)

    # 下排：三大持续运营引擎
    ops_blocks = [
        (1.90, 3.48, "规则质量审计（DaC）", C_WARN, "FFFBEB", "FDE68A",
         "纳管代码门禁与WAF/IDS/Sigma规则，审计误报率(<5%)与//NOSONAR绕过"),
        (5.54, 3.48, "安全情报遥感与 SOAR 应急", "EA580C", "FFF7ED", "FDBA74",
         "7×24多源CVE遥感 → 秒级碰撞SBOM/指纹 → SOAR一键拉群三阶段止血"),
        (9.18, 3.48, "红黑对抗与 ASRC 众测", C_GATE, "FFF1F2", "FECDD3",
         "常态化红黑实战对抗 + ASRC白帽众测悬赏，\n深挖未知业务逻辑漏洞并反哺SDL"),
    ]
    for ox, ow, ot, oc, obg, obdr, ob in ops_blocks:
        add_round_rect(slide, ox, 5.70, ow, 0.98, fill_hex=obg, line_hex=obdr)
        add_rect(slide, ox, 5.70, 0.065, 0.98, fill_hex=oc)
        add_text(slide, ox + 0.16, 5.78, ow - 0.28, 0.26, ot, font_name=font_name, font_size=10.2, bold=True, color_hex=oc)
        add_text(slide, ox + 0.16, 6.08, ow - 0.28, 0.52, ob, font_name=font_name, font_size=8.8, bold=False, color_hex=C_BODY, line_spacing=1.24)


def build_slide_04_shift_left(prs, font_name, version):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(
        slide, 3, 9, "源头左移 · 需求设计与编码规范",
        "把安全嵌入 PRD 与 IDE 源头，在敲下第一行代码前消除 60% 常见隐患",
        font_name, version,
    )

    cols = [
        ("01 安全需求与方案设计", "让研发“知道安全要求是什么”", C_DEV, "EFF6FF", "BFDBFE",
         [("分级安全基线自动匹配", "按等保级别、数据敏感度(L1~L4)与公网暴露面，自动注入认证、越权、脱敏与审计需求。"),
          ("STRIDE 威胁建模与DFD评审", "核心业务绘制数据流图，逐项识别欺骗、篡改、越权等六维威胁并落地缓解设计。"),
          ("新组件与外联准入评估", "严控高危中间件与明文协议引入，高风险架构未过安全签审禁止进入Sprint开发。")],
         "Gate G1：安全需求完整率 100% · 高危威胁设计缓解 100%"),
        ("02 安全编码与设计规范", "让安全“成为研发默认选项”", C_OPS, "ECFDF5", "99F6E4",
         [("多语言安全编码红线", "明确Java/Go/Python/JS参数化查询防注入、对象级鉴权、SSRF白名单与强加密红线。"),
          ("统一公共安全SDK封装", "将国密SM2/SM4、防XSS、上传校验、JWT验签与脱敏封装为标准SDK，开箱即用。"),
          ("IDE 实时编码防错插件", "在VSCode/IntelliJ编码阶段秒级标红注入、硬编码密钥与危险函数，提供AI一键纠偏。")],
         "落地成效：设计编码期拦截 ≥60% 逻辑越权与注入类常见缺陷"),
    ]
    cx = 0.60
    for title, sub, col, bg, bdr, items, gate in cols:
        add_round_rect(slide, cx, 1.18, 5.88, 4.74, fill_hex=C_BG_SOFT, line_hex=C_LINE)
        add_rect(slide, cx, 1.18, 5.88, 0.07, fill_hex=col)
        add_text(slide, cx + 0.24, 1.38, 5.40, 0.34, title, font_name=font_name, font_size=14.5, bold=True, color_hex=col)
        add_text(slide, cx + 0.24, 1.72, 5.40, 0.24, sub, font_name=font_name, font_size=10.2, bold=False, color_hex=C_MUTED)

        iy = 2.10
        for it, idesc in items:
            add_round_rect(slide, cx + 0.20, iy, 5.48, 1.02, fill_hex=C_WHITE, line_hex=C_LINE)
            add_text(slide, cx + 0.36, iy + 0.12, 5.16, 0.26, f"▪  {it}", font_name=font_name, font_size=11.0, bold=True, color_hex=C_INK)
            add_text(slide, cx + 0.36, iy + 0.42, 5.16, 0.50, idesc, font_name=font_name, font_size=9.8, bold=False, color_hex=C_BODY, line_spacing=1.24)
            iy += 1.12

        add_pill(slide, cx + 0.20, 5.48, 5.48, 0.32, gate, fill_hex=bg, text_hex=col, font_name=font_name, font_size=9.6, bold=True, line_hex=bdr)
        cx += 6.25

    # 底部极简产品支撑条
    add_round_rect(slide, 0.60, 6.10, 12.13, 0.72, fill_hex=C_WHITE, line_hex=C_LINE)
    add_pill(slide, 0.80, 6.28, 1.65, 0.34, "所需产品与工具链", fill_hex=C_SEC, text_hex=C_WHITE, font_name=font_name, font_size=9.5, bold=True)
    add_text(
        slide, 2.65, 6.22, 9.85, 0.46,
        "Jira / 飞书项目流程卡点  ·  OWASP Threat Dragon / IriusRisk 威胁建模  ·  企业统一安全SDK  ·  SonarLint / Semgrep IDE插件",
        font_name=font_name, font_size=10.5, bold=True, color_hex=C_BODY, valign=MSO_ANCHOR.MIDDLE,
    )


def build_slide_05_supply_chain(prs, font_name, version):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(
        slide, 4, 9, "代码托管与供应链盘点",
        "管住代码托管与密钥入口，构建全栈 SBOM 账本实现 0day 秒级定界",
        font_name, version,
    )

    # 4步清晰横向主链
    steps = [
        ("01", "托管权限与分支保护", C_DEV,
         "• 统一SSO最小授权与离职回收\n• 主干严禁直推，强制MR双签\n• 异常批量Clone/导出审计"),
        ("02", "AK/SK 提交防泄密", C_GATE,
         "• Pre-commit本地钩子拦截\n• Git服务端Push Hook双层阻断\n• 密钥/私钥/库连接串发现即吊销"),
        ("03", "私服隔离与投毒拦截", C_CYAN,
         "• 严禁研发直连公网拉取开源包\n• 统一走Nexus/Harbor私服代理\n• 自动封禁投毒包与GPL传染许可"),
        ("04", "全栈解析与SBOM建账", C_OPS,
         "• 递归解析全语言传递依赖+镜像层\n• 生成CycloneDX/SPDX标准账本\n• 映射“系统-代码仓-镜像-责任人”"),
    ]
    sx = 0.60
    for i, (num, st, col, sb) in enumerate(steps):
        add_round_rect(slide, sx, 1.24, 2.82, 4.10, fill_hex=C_BG_SOFT, line_hex=C_LINE)
        add_rect(slide, sx, 1.24, 2.82, 0.07, fill_hex=col)
        add_text(slide, sx + 0.20, 1.44, 0.80, 0.50, num, font_name=font_name, font_size=26.0, bold=True, color_hex=col)
        add_text(slide, sx + 0.20, 2.00, 2.42, 0.36, st, font_name=font_name, font_size=12.5, bold=True, color_hex=C_INK)
        add_round_rect(slide, sx + 0.16, 2.48, 2.50, 2.66, fill_hex=C_WHITE, line_hex=C_LINE)
        add_text(slide, sx + 0.28, 2.74, 2.26, 2.20, sb, font_name=font_name, font_size=10.5, bold=False, color_hex=C_BODY, line_spacing=1.72)
        if i < 3:
            add_arrow_line(slide, sx + 2.82, 3.28, sx + 3.10, 3.28, color_hex=col, width_pt=2.0)
        sx += 3.10

    # 底部双卡：Gate G2红线 vs 产品能力
    add_round_rect(slide, 0.60, 5.56, 6.00, 1.24, fill_hex="FFF5F5", line_hex="FECDD3")
    add_pill(slide, 0.82, 5.72, 1.80, 0.30, "Gate G2 供应链红线", fill_hex=C_GATE, text_hex=C_WHITE, font_name=font_name, font_size=9.5, bold=True)
    add_text(
        slide, 0.82, 6.12, 5.56, 0.56,
        "硬编码密钥 0 容忍  ·  核心系统 SBOM 覆盖 100%\n恶意投毒包、未审批高危组件及强传染协议强制阻断构建",
        font_name=font_name, font_size=10.2, bold=True, color_hex=C_INK, line_spacing=1.30,
    )

    add_round_rect(slide, 6.80, 5.56, 5.93, 1.24, fill_hex=C_WHITE, line_hex=C_LINE)
    add_pill(slide, 7.02, 5.72, 1.80, 0.30, "所需产品与开源栈", fill_hex=C_DEV, text_hex=C_WHITE, font_name=font_name, font_size=9.5, bold=True)
    add_text(
        slide, 7.02, 6.12, 5.50, 0.56,
        "代码托管与防泄密：GitLab EE / Gitleaks / TruffleHog\n私服与SBOM：Nexus / Harbor / Syft / Dependency-Track / OpenSCA",
        font_name=font_name, font_size=10.0, bold=False, color_hex=C_BODY, line_spacing=1.30,
    )


def build_slide_06_scan_audit(prs, font_name, version):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(
        slide, 5, 9, "安全扫描与审计",
        "分层触发四大扫描防线，以函数可达性验真把误报噪音压降 70%+",
        font_name, version,
    )

    engines = [
        ("PR 增量 · 秒~分钟级", "01 SAST 静态代码扫描", C_DEV, "EFF6FF",
         "• 原理：AST语法树 + 跨函数污点追踪。\n• 重点：注入、反序列化、SSRF、硬编码。\n• 门禁：Diff增量扫，只拦本次新增高危。",
         "Semgrep / CodeQL /\nSonarQube / 代码卫士"),
        ("CI 构建 · 分钟级", "02 SCA 与镜像扫描", C_CYAN, "ECFEFF",
         "• 原理：解析Lock文件与镜像OS层CVE。\n• 降噪：调用链可达性分析，剔除未调用噪音。\n• 合规：同步审计开源许可证传染风险。",
         "Trivy / Grype /\nDependency-Track / Snyk"),
        ("测试联调 · 小时级", "03 IAST / DAST 灰黑盒", C_OPS, "ECFDF5",
         "• 灰盒IAST：插桩随功能测试捕捉源码行号。\n• 黑盒API：契约爬扫未授权、越权与泄露。\n• 优势：实锤可触发漏洞，误报率极低。",
         "洞态IAST / OWASP ZAP /\nNuclei / X-Ray"),
        ("重大版本 · 专项深度", "04 人工业务逻辑审计", C_SEC, "F1F5F9",
         "• 聚焦：垂直/水平越权(IDOR)、支付与状态机绕过、并发竞态及密码实现。\n• 沉淀：专家审计发现反哺为自定义AST规则。",
         "专家审计Checklist +\n自定义AST规则模板"),
    ]
    ex = 0.60
    for pace, title, col, bg, body, prod in engines:
        add_round_rect(slide, ex, 1.18, 2.86, 4.50, fill_hex=C_BG_SOFT, line_hex=C_LINE)
        add_pill(slide, ex + 0.16, 1.32, 2.54, 0.28, pace, fill_hex=bg, text_hex=col, font_name=font_name, font_size=9.0, bold=True)
        add_text(slide, ex + 0.16, 1.72, 2.54, 0.34, title, font_name=font_name, font_size=12.0, bold=True, color_hex=col)

        add_round_rect(slide, ex + 0.14, 2.14, 2.58, 2.66, fill_hex=C_WHITE, line_hex=C_LINE)
        add_text(slide, ex + 0.26, 2.30, 2.34, 2.34, body, font_name=font_name, font_size=9.8, bold=False, color_hex=C_BODY, line_spacing=1.36)

        add_round_rect(slide, ex + 0.14, 4.92, 2.58, 0.62, fill_hex=C_WHITE, line_hex=C_LINE)
        add_text(slide, ex + 0.24, 5.02, 2.38, 0.44, prod, font_name=font_name, font_size=9.0, bold=True, color_hex=col, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE)
        ex += 3.09

    # 底部降噪与Gate G3
    add_round_rect(slide, 0.60, 5.86, 6.45, 0.96, fill_hex="EFF6FF", line_hex="BFDBFE")
    add_pill(slide, 0.80, 6.00, 1.90, 0.28, "多引擎智能去重降噪", fill_hex=C_DEV, text_hex=C_WHITE, font_name=font_name, font_size=9.2, bold=True)
    add_text(
        slide, 0.80, 6.34, 6.05, 0.38,
        "SAST污点栈 + SCA函数可达性 + IAST运行栈交叉验真 → 误报降幅 ≥70%",
        font_name=font_name, font_size=10.2, bold=True, color_hex=C_INK, valign=MSO_ANCHOR.MIDDLE,
    )

    add_round_rect(slide, 7.25, 5.86, 5.48, 0.96, fill_hex="FFF5F5", line_hex="FECDD3")
    add_pill(slide, 7.45, 6.00, 1.80, 0.28, "Gate G3 扫描准出红线", fill_hex=C_GATE, text_hex=C_WHITE, font_name=font_name, font_size=9.2, bold=True)
    add_text(
        slide, 7.45, 6.34, 5.08, 0.38,
        "增量极/高危漏洞硬阻断Merge；存量漏洞按SLA纳入迭代排期消缺",
        font_name=font_name, font_size=10.2, bold=True, color_hex=C_INK, valign=MSO_ANCHOR.MIDDLE,
    )


def build_slide_07_fix_release(prs, font_name, version):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(
        slide, 6, 9, "修复治理与安全发布",
        "动态定级闭环消缺 + 制品可信验签，把高危风险挡在上线之前",
        font_name, version,
    )

    # 左栏：漏洞分级修复与治理（G4）
    add_round_rect(slide, 0.60, 1.18, 5.90, 5.64, fill_hex=C_BG_SOFT, line_hex=C_LINE)
    add_rect(slide, 0.60, 1.18, 5.90, 0.07, fill_hex=C_DEV)
    add_text(slide, 0.84, 1.36, 4.00, 0.32, "漏洞分级修复与治理闭环（G4）", font_name=font_name, font_size=14.0, bold=True, color_hex=C_DEV)

    # 4枚精简SLA卡
    slas = [("P0 在野/极危", "24h", C_GATE), ("P1 高危", "7天", "EA580C"), ("P2 中危", "30天", C_DEV), ("P3 低危", "90天", C_MUTED)]
    sx = 0.84
    for st, sv, sc in slas:
        add_round_rect(slide, sx, 1.80, 1.28, 0.86, fill_hex=C_WHITE, line_hex=C_LINE)
        add_text(slide, sx + 0.06, 1.88, 1.16, 0.22, st, font_name=font_name, font_size=8.6, bold=True, color_hex=sc, align=PP_ALIGN.CENTER)
        add_text(slide, sx + 0.06, 2.16, 1.16, 0.40, sv, font_name=font_name, font_size=18.0, bold=True, color_hex=sc, align=PP_ALIGN.CENTER)
        sx += 1.38

    fix_items = [
        ("1. 精准定级与自动派单", "融合 CVSS + KEV/EPSS在野态势 + 公网暴露面定级；ASOC去重后经 Git Blame 自动定人直推 Jira/飞书/禅道。"),
        ("2. AI 修复辅助与自动复测", "工单自带PoC复现链与最小安全版本建议；Fix PR合入后自动触发回归扫描，通过即双向闭环销项。"),
        ("3. 双签豁免与强制补偿", "架构暂不可改需业务+安全双签，有效期30~90天且强制绑定WAF/RASP虚拟补丁，到期自动恢复阻断。"),
    ]
    fy = 2.84
    for ft, fd in fix_items:
        add_round_rect(slide, 0.84, fy, 5.42, 1.10, fill_hex=C_WHITE, line_hex=C_LINE)
        add_text(slide, 1.00, fy + 0.12, 5.10, 0.26, ft, font_name=font_name, font_size=11.0, bold=True, color_hex=C_INK)
        add_text(slide, 1.00, fy + 0.42, 5.10, 0.58, fd, font_name=font_name, font_size=9.6, bold=False, color_hex=C_BODY, line_spacing=1.26)
        fy += 1.20

    add_pill(slide, 0.84, 6.42, 5.42, 0.28, "产品支撑：ASOC编排平台 · ITSM双向连接器(Jira/飞书/禅道)", fill_hex="EFF6FF", text_hex=C_DEV, font_name=font_name, font_size=9.0, bold=True)

    # 右栏：安全发布与可信准出（G5）
    add_round_rect(slide, 6.83, 1.18, 5.90, 5.64, fill_hex=C_BG_SOFT, line_hex=C_LINE)
    add_rect(slide, 6.83, 1.18, 5.90, 0.07, fill_hex=C_OPS)
    add_text(slide, 7.07, 1.36, 4.20, 0.32, "安全发布与可信准出（G5）", font_name=font_name, font_size=14.0, bold=True, color_hex=C_OPS)

    rel_items = [
        ("1. 发布准出合规清单自动核验", "发布流水线强制核验SAST/SCA/镜像/IAST全覆盖、无超期未治P0/P1漏洞、所有豁免均在有效审批期内。"),
        ("2. 制品可信签名与 K8s 准入验签", "基于 Cosign 对制品与镜像签名并绑定SLSA溯源；K8s部署 OPA Gatekeeper / Kyverno，未签名或被篡改镜像禁止拉起。"),
        ("3. IaC 基线扫描与灰度秒级回滚", "拦截特权容器、宿主机挂载与明文配置；生产执行金丝雀/蓝绿发布，结合健康探针与异常指标实现秒级自动回滚。"),
    ]
    ry = 1.80
    for rt, rd in rel_items:
        add_round_rect(slide, 7.07, ry, 5.42, 1.44, fill_hex=C_WHITE, line_hex=C_LINE)
        add_text(slide, 7.23, ry + 0.16, 5.10, 0.28, rt, font_name=font_name, font_size=11.5, bold=True, color_hex=C_INK)
        add_text(slide, 7.23, ry + 0.50, 5.10, 0.80, rd, font_name=font_name, font_size=10.0, bold=False, color_hex=C_BODY, line_spacing=1.32)
        ry += 1.56

    add_pill(slide, 7.07, 6.42, 5.42, 0.28, "产品支撑：Harbor制品库 · Cosign/SLSA · OPA Gatekeeper / Kyverno", fill_hex="ECFDF5", text_hex=C_OPS, font_name=font_name, font_size=9.0, bold=True)


def build_slide_08_runtime_rules(prs, font_name, version):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(
        slide, 7, 9, "运行环境治理与规则质量审计",
        "生产态暴露面兜底反哺研发，用 DaC 持续审计代码与防护规则有效性",
        font_name, version,
    )

    # 左栏：运行环境漏洞检查与治理（G6）
    add_round_rect(slide, 0.60, 1.18, 5.90, 5.64, fill_hex=C_BG_SOFT, line_hex=C_LINE)
    add_rect(slide, 0.60, 1.18, 5.90, 0.07, fill_hex=C_OPS)
    add_text(slide, 0.84, 1.36, 4.40, 0.32, "运行环境漏洞检查与治理（G6）", font_name=font_name, font_size=14.0, bold=True, color_hex=C_OPS)

    rt_items = [
        ("1. 全域运行资产与暴露面体检", "融合云API、Agent与无代理指纹采集，全面纳管主机、K8s、数据库与Web/API，持续收敛公网高危端口与弱口令。"),
        ("2. “有毒组合”精准识别与优先治理", "自动关联「公网暴露 + 可利用高危漏洞 + 高敏数据/特权权限」叠加主机，告别平均用力，集中资源消缺最危险敞口。"),
        ("3. 无停机兜底与镜像溯源反哺研发", "支持 Ansible 批量热修与快照回滚；无法重启系统启用 RASP/WAF 虚拟补丁止血；通过镜像Digest反向派单至代码仓防复发。"),
    ]
    ry = 1.84
    for t, d in rt_items:
        add_round_rect(slide, 0.84, ry, 5.42, 1.42, fill_hex=C_WHITE, line_hex=C_LINE)
        add_text(slide, 1.00, ry + 0.16, 5.10, 0.28, t, font_name=font_name, font_size=11.5, bold=True, color_hex=C_INK)
        add_text(slide, 1.00, ry + 0.50, 5.10, 0.80, d, font_name=font_name, font_size=10.0, bold=False, color_hex=C_BODY, line_spacing=1.32)
        ry += 1.54

    add_pill(slide, 0.84, 6.42, 5.42, 0.28, "产品支撑：CNAPP/CWPP · HIDS/EDR · EASM · Ansible · RASP/WAF", fill_hex="ECFDF5", text_hex=C_OPS, font_name=font_name, font_size=9.0, bold=True)

    # 右栏：运行与代码规则质量管理/审计（DaC）
    add_round_rect(slide, 6.83, 1.18, 5.90, 5.64, fill_hex=C_BG_SOFT, line_hex=C_LINE)
    add_rect(slide, 6.83, 1.18, 5.90, 0.07, fill_hex=C_WARN)
    add_text(slide, 7.07, 1.36, 4.60, 0.32, "代码与运行规则质量审计（DaC）", font_name=font_name, font_size=14.0, bold=True, color_hex=C_WARN)

    dac_items = [
        ("1. 研发态：分级门禁与 100% 绕过审计", "规范Error/Warn/Info分级阈值，将内部鉴权/脱敏规范转为自定义AST规则；100%自动抓取审计 //NOSONAR、#nosec 防恶意绕过。"),
        ("2. 运行态：多源规则统一纳管与保鲜审计", "纳管WAF、Suricata/IDS、Sigma日志与RASP规则并映射ATT&CK；定期审计TP命中率与误报率(<5%)，清理90天零命中僵尸规则。"),
        ("3. 规则即代码与 AI 沙箱验证发布", "所有规则Git版本化管理；新CVE爆发时由AI生成Nuclei/WAF/Sigma草案，经沙箱PoC验真与业务回放无误杀后灰度生效。"),
    ]
    ry = 1.84
    for t, d in dac_items:
        add_round_rect(slide, 7.07, ry, 5.42, 1.42, fill_hex=C_WHITE, line_hex=C_LINE)
        add_text(slide, 7.23, ry + 0.16, 5.10, 0.28, t, font_name=font_name, font_size=11.5, bold=True, color_hex=C_INK)
        add_text(slide, 7.23, ry + 0.50, 5.10, 0.80, d, font_name=font_name, font_size=10.0, bold=False, color_hex=C_BODY, line_spacing=1.32)
        ry += 1.54

    add_pill(slide, 7.07, 6.42, 5.42, 0.28, "产品支撑：SonarQube · Semgrep Pro · OPA · 统一DaC规则中心 · AI规则引擎", fill_hex="FFFBEB", text_hex=C_WARN, font_name=font_name, font_size=9.0, bold=True)


def build_slide_09_continuous_ops(prs, font_name, version):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(
        slide, 8, 9, "持续运营闭环",
        "情报遥感 × SOAR应急 × 红黑对抗 × ASRC众测，驱动体系持续进化",
        font_name, version,
    )

    # 上排 4 大持续运营支柱
    pillars = [
        ("01", "安全情报遥感 (TIP)", C_DEV,
         "• 7×24汇聚NVD/CNVD、KEV、EPSS与PoC。\n• 99类企业组件白名单降噪 + AI研判高热榜。\n• 秒级双向碰撞SBOM与运行指纹定界。"),
        ("02", "SOAR 自动化应急", C_OPS,
         "• 一键立案，自动拉建飞书/钉钉/企微作战群。\n• 「发现(PoC)→检测(IDS/SOC)→防护(WAF/RASP)」三阶段协同。\n• ITSM工单双向督办与SLA超时升级。"),
        ("03", "红黑实战对抗演练", C_GATE,
         "• 针对核心业务定期开展红黑无预告对抗。\n• 真实检验外网暴露面收敛、检测与拦截能力。\n• 实测并压降应急响应MTTR指标。"),
        ("04", "ASRC 白帽众测运营", C_WARN,
         "• 建设企业ASRC应急响应中心与悬赏众测。\n• 汇聚外部白帽深挖业务逻辑与0day风险。\n• 漏洞按SDL流程闭环消缺并奖励沉淀。"),
    ]
    px = 0.60
    for num, pt, col, pb in pillars:
        add_round_rect(slide, px, 1.22, 2.86, 3.68, fill_hex=C_BG_SOFT, line_hex=C_LINE)
        add_rect(slide, px, 1.22, 2.86, 0.07, fill_hex=col)
        add_text(slide, px + 0.18, 1.40, 0.70, 0.44, num, font_name=font_name, font_size=22.0, bold=True, color_hex=col)
        add_text(slide, px + 0.18, 1.88, 2.50, 0.32, pt, font_name=font_name, font_size=12.5, bold=True, color_hex=C_INK)
        add_round_rect(slide, px + 0.14, 2.28, 2.58, 2.44, fill_hex=C_WHITE, line_hex=C_LINE)
        add_text(slide, px + 0.24, 2.44, 2.38, 2.12, pb, font_name=font_name, font_size=9.7, bold=False, color_hex=C_BODY, line_spacing=1.34)
        px += 3.09

    # 下排：典型0day应急实战时序条（横向一字排开，一眼看懂）
    add_round_rect(slide, 0.60, 5.12, 12.13, 1.70, fill_hex=C_WHITE, line_hex=C_LINE)
    add_text(
        slide, 0.84, 5.26, 7.20, 0.28,
        "高热 0day 应急与反哺实战闭环（MTTR 从天级压降至分钟/小时级）",
        font_name=font_name, font_size=12.0, bold=True, color_hex=C_INK,
    )
    add_pill(slide, 10.30, 5.26, 2.20, 0.26, "经验100%反哺SDL卡点", fill_hex="ECFDF5", text_hex=C_OPS, font_name=font_name, font_size=9.0, bold=True)

    tl = [
        ("T+0m", "TIP捕获与AI研判", C_GATE),
        ("T+3m", "SBOM/指纹秒级定界", C_WARN),
        ("T+10m", "SOAR拉群+虚拟止血", C_DEV),
        ("T+2h", "门禁热修发布验真", C_OPS),
        ("T+24h", "沉淀规则反哺SDL", C_SEC),
    ]
    tx = 0.84
    for i, (tm, td, tc) in enumerate(tl):
        add_round_rect(slide, tx, 5.70, 2.14, 0.90, fill_hex=C_BG_SOFT, line_hex=C_LINE)
        add_pill(slide, tx + 0.14, 5.82, 0.82, 0.26, tm, fill_hex=tc, text_hex=C_WHITE, font_name=font_name, font_size=9.0, bold=True)
        add_text(slide, tx + 0.14, 6.16, 1.86, 0.34, td, font_name=font_name, font_size=10.0, bold=True, color_hex=C_INK, valign=MSO_ANCHOR.MIDDLE)
        if i < 4:
            add_arrow_line(slide, tx + 2.14, 6.15, tx + 2.38, 6.15, color_hex=tc, width_pt=1.8)
        tx += 2.38


def build_slide_10_roadmap(prs, font_name, version):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(
        slide, 9, 9, "产品全景与落地路径",
        "SDL 全链路产品能力矩阵与 12 个月分阶段演进路线",
        font_name, version,
    )

    # 上半部：精炼 5 行矩阵表（大字易读）
    add_round_rect(slide, 0.60, 1.14, 12.13, 3.42, fill_hex=C_WHITE, line_hex=C_LINE)
    add_rect(slide, 0.60, 1.14, 12.13, 0.40, fill_hex=C_SEC)
    cols_meta = [
        ("SDL 治理域", 0.78, 2.20),
        ("核心卡点红线", 3.04, 3.10),
        ("代表产品 / 开源生态", 6.20, 3.90),
        ("核心业务收益", 10.18, 2.40),
    ]
    for ht, hx, hw in cols_meta:
        add_text(slide, hx, 1.17, hw, 0.34, ht, font_name=font_name, font_size=10.2, bold=True, color_hex=C_WHITE, valign=MSO_ANCHOR.MIDDLE)

    rows = [
        ("1. 需求设计 & 编码规范", "G1：无安全需求/建模禁止入Sprint", "Jira/飞书 · Threat Dragon · 安全SDK · SonarLint", "源头拦截 ≥60% 设计注入缺陷", C_DEV),
        ("2. 代码托管 & 供应链", "G2：硬编码密钥0容忍；核心SBOM 100%", "GitLab · Gitleaks · Nexus/Harbor · Syft · Dependency-Track", "未知0day秒级定位业务与仓", C_CYAN),
        ("3. 安全扫描 & 修复发布", "G3~G5：增量高危阻断Merge；未签名禁入K8s", "Semgrep/CodeQL · Trivy · 洞态IAST · ASOC · Cosign/OPA", "误报↓70% · 杜绝高危带病上线", C_GATE),
        ("4. 运行治理 & 规则审计", "G6：有毒组合清零；规则误报<5%且100%防绕过", "CNAPP/HIDS · Ansible · RASP/WAF · 统一DaC规则中心", "生产无停机兜底与规则保鲜", C_OPS),
        ("5. 情报应急 & 红黑众测", "7×24遥感；高热0day 10m止血；常态红黑/ASRC", "AegisOps/TIP · AgenticSOC · SOAR · 红黑演练 · ASRC平台", "MTTR↓80%+ · 实战反哺SDL", C_WARN),
    ]
    ry = 1.54
    for i, (c1, c2, c3, c4, rc) in enumerate(rows):
        bg = C_BG_SOFT if i % 2 == 1 else C_WHITE
        add_rect(slide, 0.61, ry, 12.11, 0.59, fill_hex=bg)
        add_rect(slide, 0.61, ry + 0.06, 0.06, 0.47, fill_hex=rc)
        add_rect(slide, 0.61, ry + 0.585, 12.11, 0.008, fill_hex=C_LINE)
        vals = [(c1, True, rc), (c2, False, C_INK), (c3, False, C_BODY), (c4, True, rc)]
        for (vt, vb, vc), (_, hx, hw) in zip(vals, cols_meta):
            add_text(slide, hx, ry + 0.04, hw, 0.51, vt, font_name=font_name, font_size=9.4, bold=vb, color_hex=vc, valign=MSO_ANCHOR.MIDDLE)
        ry += 0.60

    # 下半部：3 阶段演进路线图
    add_text(slide, 0.60, 4.72, 8.00, 0.30, "分阶段实施路线图（小步快跑 · 先立卡点 · 持续演进）", font_name=font_name, font_size=13.0, bold=True, color_hex=C_INK)
    phases = [
        ("Phase 1（1~3个月）", "摸底建链与核心卡点", C_DEV,
         "• 盘清代码仓与生产资产，建立核心SBOM台账。\n• CI接入Gitleaks/SAST/SCA，上线增量P0/P1硬卡点。\n• 打通ASOC与ITSM工单闭环及基础修复SLA。"),
        ("Phase 2（4~6个月）", "全面左移与运行深化", C_OPS,
         "• 落地需求基线、STRIDE建模、统一SDK与IDE插件。\n• 上线Cosign制品签名与K8s OPA准入安全发布。\n• 部署暴露面体检与DaC规则审计，收敛有毒组合。"),
        ("Phase 3（7~12个月）", "情报自治与实战对抗", C_WARN,
         "• 打通TIP情报×SBOM×运行指纹秒级自动碰撞。\n• 落地SOAR三阶段协同止血与AI辅助规则生成。\n• 常态化开展红黑对抗演练与ASRC白帽众测运营。"),
    ]
    px = 0.60
    for i, (pt, ptitle, pc, pd) in enumerate(phases):
        add_round_rect(slide, px, 5.12, 3.84, 1.70, fill_hex=C_BG_SOFT, line_hex=C_LINE)
        add_rect(slide, px, 5.12, 3.84, 0.06, fill_hex=pc)
        add_pill(slide, px + 0.16, 5.26, 1.44, 0.26, pt, fill_hex=pc, text_hex=C_WHITE, font_name=font_name, font_size=8.6, bold=True)
        add_text(slide, px + 1.68, 5.26, 2.02, 0.26, ptitle, font_name=font_name, font_size=10.5, bold=True, color_hex=C_INK, valign=MSO_ANCHOR.MIDDLE)
        add_text(slide, px + 0.16, 5.64, 3.52, 1.08, pd, font_name=font_name, font_size=9.2, bold=False, color_hex=C_BODY, line_spacing=1.30)
        if i < 2:
            add_arrow_line(slide, px + 3.84, 5.97, px + 4.14, 5.97, color_hex=pc, width_pt=1.8)
        px += 4.14


def build_slide_11_closing(prs, font_name, version):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_rect(slide, 0.00, 0.00, 0.22, 4.20, fill_hex=C_DEV)
    add_rect(slide, 0.00, 4.20, 0.22, 1.80, fill_hex=C_OPS)
    add_rect(slide, 0.00, 6.00, 0.22, 1.50, fill_hex=C_GATE)

    add_text(
        slide, 1.60, 2.65, 10.13, 0.65,
        "感谢聆听 · 欢迎交流探讨",
        font_name=font_name, font_size=34.0, bold=True, color_hex=C_INK, align=PP_ALIGN.CENTER,
    )
    add_text(
        slide, 1.80, 3.48, 9.73, 0.42,
        "以业务链路定责卡点  ·  以SDL左移防患未然  ·  以实战运营持续进化",
        font_name=font_name, font_size=14.0, bold=False, color_hex=C_MUTED, align=PP_ALIGN.CENTER,
    )

    tags = [
        ("源头左移", C_DEV, "EFF6FF", "BFDBFE"),
        ("刚性卡点", C_GATE, "FFF1F2", "FECDD3"),
        ("运行兜底", C_OPS, "ECFDF5", "99F6E4"),
        ("实战运营", C_WARN, "FFFBEB", "FDE68A"),
    ]
    tx = 3.65
    for txt, tc, bg, bdr in tags:
        add_pill(slide, tx, 4.28, 1.38, 0.36, txt, fill_hex=bg, text_hex=tc, font_name=font_name, font_size=10.2, bold=True, line_hex=bdr)
        tx += 1.55

    add_text(
        slide, 5.20, 6.45, 2.93, 0.30,
        f"SDL 全链路漏洞治理技术方案  ·  {version}",
        font_name=font_name, font_size=9.5, bold=False, color_hex=C_LIGHT, align=PP_ALIGN.CENTER,
    )


def main():
    parser = argparse.ArgumentParser(description="Generate Minimalist Executive SDL PPTX (v2.0)")
    parser.add_argument("--font", default="PingFang SC", help="Font family name")
    parser.add_argument("--version", default=DEFAULT_VERSION, help="Version tag (default: v2.0)")
    parser.add_argument("--output", default=None, help="Output PPTX path")
    args = parser.parse_args()

    out_path = args.output or os.path.join(
        DEFAULT_OUTPUT_DIR, f"{DEFAULT_BASE_NAME}_{args.version}.pptx"
    )

    prs = Presentation()
    prs.slide_width = Inches(SLIDE_W_IN)
    prs.slide_height = Inches(SLIDE_H_IN)

    build_slide_01_cover(prs, args.font, args.version)
    build_slide_02_why_sdl(prs, args.font, args.version)
    build_slide_03_arch(prs, args.font, args.version)
    build_slide_04_shift_left(prs, args.font, args.version)
    build_slide_05_supply_chain(prs, args.font, args.version)
    build_slide_06_scan_audit(prs, args.font, args.version)
    build_slide_07_fix_release(prs, args.font, args.version)
    build_slide_08_runtime_rules(prs, args.font, args.version)
    build_slide_09_continuous_ops(prs, args.font, args.version)
    build_slide_10_roadmap(prs, args.font, args.version)
    build_slide_11_closing(prs, args.font, args.version)

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    prs.save(out_path)
    print(f"Generated {len(prs.slides)} slides -> {out_path} (font={args.font}, version={args.version})")


if __name__ == "__main__":
    main()
