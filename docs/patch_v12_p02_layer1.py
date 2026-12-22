#!/usr/bin/env python3
"""
基于当前 v1.2（14页）原件，仅优化 P02 第一层：
去除重复的“修复成本倍率 1x~30x”进度条，改为每阶段“业务后果 + 治理收益”对照结构。
100% 保留第 1 页、P02 中下两层及第 3~14 页全部内容。
"""

import os
import sys
from pptx import Presentation
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from generate_sdl_vuln_governance_ppt import (
    C_BORDER,
    C_CYAN,
    C_NAVY,
    C_ORANGE_BRT,
    C_TEXT_MAIN,
    C_TEXT_MUTED,
    C_WHITE,
    add_pill,
    add_rect,
    add_round_rect,
    add_text,
)
from upgrade_v12_os_docker_mw import replace_text_keep_style

TARGET_PPTX = (
    "/Users/michael/Documents/ChatGPT/cve_vuln/docs/"
    "基于SDL全链路卡点与安全左移的漏洞治理技术方案_v1.2.pptx"
)
BACKUP_PPTX = (
    "/Users/michael/.gemini/antigravity/brain/7eb57130-4531-49a1-8322-5a5fa25c25bf/"
    "scratch/backup_v1.2_before_p02_fix.pptx"
)
FONT_NAME = "PingFang SC"


def main():
    src = BACKUP_PPTX if os.path.exists(BACKUP_PPTX) else TARGET_PPTX
    prs = Presentation(src)
    assert len(prs.slides) == 14, f"Expected 14 slides, got {len(prs.slides)}"

    s2 = prs.slides[1]
    C_CRIMSON = "BE123C"

    # 1. 更新副标题与左侧诊断条文案
    replace_text_keep_style(
        s2.shapes[9],
        "直击业务链路四大结构性断层与连锁业务风险，以“四维范式跃迁 + 务实灰度落地”打通安全左移最后一公里",
    )
    replace_text_keep_style(s2.shapes[18], "风险逐级传导")
    replace_text_keep_style(s2.shapes[19], "从技术隐患\n演变为业务事故")

    # 2. 移除 4 张卡底部的“修复成本倍率 + 1x/5x/15x/30x + 进度条”形状
    remove_indices = [25, 26, 27, 28, 35, 36, 37, 38, 45, 46, 47, 48, 55, 56, 57, 58]
    spTree = s2.shapes._spTree
    for idx in sorted(remove_indices, reverse=True):
        spTree.remove(s2.shapes[idx]._element)

    # 3. 为 4 张阶段卡绘制差异化“业务后果 + 治理收益”微卡
    cards_meta = [
        (1.66, C_NAVY, "EFF6FF", "BFDBFE",
         "架构缺陷上线难改，推倒返工延期",
         "设计期定规矩，杜绝结构性返工"),
        (4.50, C_CYAN, "E0F2FE", "BAE6FD",
         "高危依赖/基镜像向多个业务扩散",
         "守住代码与底座，切断链式传染"),
        (7.34, C_ORANGE_BRT, "FFF7ED", "FED7AA",
         "误报消耗工时，赶工被迫带病上线",
         "精准降噪不卡死，兼顾效率质量"),
        (10.18, C_CRIMSON, "FFF1F2", "FECDD3",
         "0day停服止血，合规通报与舆情",
         "业务零中断兜底，守牢合规底线"),
    ]
    for cx, col, bg, bdr, conseq, benefit in cards_meta:
        # 细分割线
        add_rect(s2, cx + 0.14, 2.28, 2.38, 0.008, fill_hex=C_BORDER)

        # 后果微条
        add_round_rect(s2, cx + 0.14, 2.36, 2.38, 0.34, fill_hex="F8FAFC", line_hex=C_BORDER, adj=4000)
        add_pill(
            s2, cx + 0.19, 2.42, 0.36, 0.22, "后果",
            fill_hex="E2E8F0", text_hex=C_TEXT_MUTED, font_name=FONT_NAME, font_size=7.4, bold=True, adj=18000,
        )
        add_text(
            s2, cx + 0.60, 2.37, 1.88, 0.32, conseq,
            font_name=FONT_NAME, font_size=7.6, bold=False, color_hex=C_TEXT_MUTED, valign=MSO_ANCHOR.MIDDLE,
        )

        # 收益微条
        add_round_rect(s2, cx + 0.14, 2.75, 2.38, 0.36, fill_hex=bg, line_hex=bdr, adj=4000)
        add_pill(
            s2, cx + 0.19, 2.82, 0.36, 0.22, "收益",
            fill_hex=col, text_hex=C_WHITE, font_name=FONT_NAME, font_size=7.4, bold=True, adj=18000,
        )
        add_text(
            s2, cx + 0.60, 2.76, 1.88, 0.34, benefit,
            font_name=FONT_NAME, font_size=7.7, bold=True, color_hex=C_TEXT_MAIN, valign=MSO_ANCHOR.MIDDLE,
        )

    prs.save(TARGET_PPTX)
    print(f"Patched P02 Layer 1 in {TARGET_PPTX} (total slides={len(prs.slides)})")


if __name__ == "__main__":
    main()
