#!/usr/bin/env python3
"""
基于当前 v1.2（14页）原件，仅优化第 3 页（02 总体技术架构）的顶部业务交付泳道：
增加标准 SDLC 六大过程环节箭头条（需求设计 Design → 开发编码 Code → 构建集成 Build → 测试验证 Test → 发布部署 Release → 运维响应 Operate），
并与下方研发/运维业务动作卡及 G1–G6 安全卡点逐列 1:1 映射。
100% 保留第 1~2 页、第 4~14 页及第 3 页中下泳道所有内容。
"""

import os
import sys
from pptx import Presentation
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from generate_sdl_vuln_governance_ppt import (
    C_GREEN,
    C_NAVY,
    C_SLATE_DARK,
    C_TEAL,
    C_TEXT_BODY,
    C_WHITE,
    add_arrow_line,
    add_pill,
    add_rect,
    add_round_rect,
    add_text,
    apply_font_xml,
    rgb,
    set_flat_effect,
    set_round_adj,
)
from upgrade_v12_os_docker_mw import replace_text_keep_style

TARGET_PPTX = (
    "/Users/michael/Documents/ChatGPT/cve_vuln/docs/"
    "基于SDL全链路卡点与安全左移的漏洞治理技术方案_v1.2.pptx"
)
BACKUP_PPTX = (
    "/Users/michael/.gemini/antigravity/brain/7eb57130-4531-49a1-8322-5a5fa25c25bf/"
    "scratch/backup_v1.2_before_sdlc_fix.pptx"
)
FONT_NAME = "PingFang SC"


def add_sdlc_chevron(slide, x, y, w, h, text, fill_hex, is_first=False):
    shape_kind = MSO_SHAPE.PENTAGON if is_first else MSO_SHAPE.CHEVRON
    sh = slide.shapes.add_shape(shape_kind, Inches(x), Inches(y), Inches(w), Inches(h))
    set_round_adj(sh, 24000)
    sh.fill.solid()
    sh.fill.fore_color.rgb = rgb(fill_hex)
    sh.line.fill.background()
    set_flat_effect(sh)

    tf = sh.text_frame
    tf.word_wrap = False
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = Inches(0.06 if is_first else 0.12)
    tf.margin_right = Inches(0.08)
    tf.margin_top = Inches(0.01)
    tf.margin_bottom = Inches(0.01)
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = text
    apply_font_xml(r, FONT_NAME, 8.0, bold=True, color_hex=C_WHITE)
    return sh


def main():
    src = BACKUP_PPTX if os.path.exists(BACKUP_PPTX) else TARGET_PPTX
    prs = Presentation(src)
    assert len(prs.slides) == 14, f"Expected 14 slides, got {len(prs.slides)}"

    s3 = prs.slides[2]

    # 1. 更新副标题，点明“标准 SDLC 六大过程环节”
    replace_text_keep_style(
        s3.shapes[9],
        "以标准 SDLC 六大过程环节为骨架，清晰划分研发/测试(Dev/QA)、运维(Ops)与安全(Sec)边界，逐环节植入 G1–G6 刚性卡点",
    )

    # 2. 更新 G2 / G4 卡点命名使其与 SDLC 环节 1:1 呼应
    replace_text_keep_style(s3.shapes[69], "G2 编码卡点")
    replace_text_keep_style(s3.shapes[81], "G4 验证卡点")

    # 3. 移除原顶部业务泳道形状 [14..55]
    spTree = s3.shapes._spTree
    for idx in range(55, 13, -1):
        spTree.remove(s3.shapes[idx]._element)

    # 4. 重绘 Row A：角色域归属条 (y=1.10, h=0.22)
    add_pill(
        s3, 0.45, 1.10, 1.18, 0.22, "角色 × SDLC",
        fill_hex="F1F5F9", text_hex=C_TEXT_BODY, font_name=FONT_NAME, font_size=8.2, bold=True, line_hex="CBD5E1", adj=18000,
    )
    add_pill(
        s3, 1.72, 1.10, 7.36, 0.22, "研发与测试侧（Dev / QA）· 覆盖 SDLC 需求设计 / 开发编码 / 构建集成 / 测试验证",
        fill_hex="EBF3FC", text_hex=C_NAVY, font_name=FONT_NAME, font_size=8.4, bold=True, line_hex="93C5FD", adj=18000,
    )
    add_pill(
        s3, 9.24, 1.10, 3.64, 0.22, "运维侧（Ops）· 覆盖 SDLC 发布部署 / 运维响应",
        fill_hex="DCFAE8", text_hex=C_GREEN, font_name=FONT_NAME, font_size=8.4, bold=True, line_hex="86EFAC", adj=18000,
    )

    # 5. 重绘 Row B：标准 SDLC 六大过程环节箭头条 (y=1.36, h=0.30)
    add_pill(
        s3, 0.45, 1.36, 1.18, 0.30, "SDLC 标准流程",
        fill_hex=C_SLATE_DARK, text_hex=C_WHITE, font_name=FONT_NAME, font_size=8.3, bold=True, adj=12000,
    )

    cols = [
        (1.72, 1.72),
        (3.60, 1.72),
        (5.48, 1.72),
        (7.36, 1.72),
        (9.24, 1.74),
        (11.14, 1.74),
    ]
    sdlc_stages = [
        ("1. 需求设计 Design", "004B97", True),
        ("2. 开发编码 Code", "005B9E", False),
        ("3. 构建集成 Build", "0077B6", False),
        ("4. 测试验证 Test", "0284C7", False),
        ("5. 发布部署 Release", "0F766E", False),
        ("6. 运维响应 Operate", "005B28", False),
    ]
    for (cx, cw), (st_txt, st_col, is_first) in zip(cols, sdlc_stages):
        w_chev = cw + 0.04 if st_txt[0] != "6" else cw
        add_sdlc_chevron(s3, cx, 1.36, w_chev, 0.30, st_txt, st_col, is_first=is_first)

    # 6. 重绘 Row C：各 SDLC 环节对应的具体业务交付动作卡 (y=1.71, h=0.82，底边 y=2.53 精准对接红色卡点箭头)
    add_round_rect(s3, 0.45, 1.71, 1.18, 0.82, fill_hex="F8FAFC", line_hex="CBD5E1")
    add_pill(s3, 0.54, 1.77, 1.00, 0.22, "研发/测试 Dev", fill_hex=C_NAVY, text_hex=C_WHITE, font_name=FONT_NAME, font_size=8.0, bold=True)
    add_pill(s3, 0.54, 2.03, 1.00, 0.22, "运维 Ops", fill_hex=C_GREEN, text_hex=C_WHITE, font_name=FONT_NAME, font_size=8.0, bold=True)
    add_text(
        s3, 0.50, 2.28, 1.08, 0.20, "业务动作流",
        font_name=FONT_NAME, font_size=8.0, bold=True, color_hex=C_TEXT_BODY, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE,
    )

    biz_actions = [
        (C_NAVY, "BFDBFE", "• PRD需求分析\n• 架构接口设计\n• 技术与组件选型"),
        (C_NAVY, "BFDBFE", "• IDE本地编码\n• Git托管与MR\n• 开源依赖引入"),
        ("0284C7", "BAE6FD", "• CI自动编译打包\n• Docker镜像构建\n• 制品入库校验"),
        ("0284C7", "BAE6FD", "• 功能/集成测试\n• IAST/渗透验证\n• 缺陷修复与复测"),
        (C_TEAL, "99F6E4", "• 生产变更审批\n• K8s/主机部署\n• 灰度/金丝雀发布"),
        (C_GREEN, "86EFAC", "• 主机/Docker/中间件\n• OS补丁/内核热修\n• 初始化加固与应急"),
    ]
    for i, ((cx, cw), (bc, bbdr, bbody)) in enumerate(zip(cols, biz_actions)):
        add_round_rect(s3, cx, 1.71, cw, 0.82, fill_hex=C_WHITE, line_hex=bbdr)
        add_rect(s3, cx, 1.71, cw, 0.045, fill_hex=bc)
        add_text(
            s3, cx + 0.10, 1.80, cw - 0.20, 0.68, bbody,
            font_name=FONT_NAME, font_size=8.0, bold=False, color_hex=C_TEXT_BODY, line_spacing=1.22,
        )
        if i < 5:
            nx = cols[i + 1][0]
            arr_col = C_TEAL if i == 3 else (C_GREEN if i >= 4 else C_NAVY)
            add_arrow_line(s3, cx + cw, 2.12, nx, 2.12, color_hex=arr_col, width_pt=1.5)

    prs.save(TARGET_PPTX)
    print(f"Patched Slide 3 SDLC mapping in {TARGET_PPTX}")


if __name__ == "__main__":
    main()
