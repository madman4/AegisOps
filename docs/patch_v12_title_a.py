#!/usr/bin/env python3
"""
将方案 A 标题无损应用到当前 14 页 v1.2 PPTX，并同步更新封面主副标题、版本标识、全局页脚及文件名。
"""

import os
import sys
from pptx import Presentation

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from upgrade_v12_os_docker_mw import replace_text_keep_style

DOCS_DIR = "/Users/michael/Documents/ChatGPT/cve_vuln/docs"
OLD_PPTX = os.path.join(DOCS_DIR, "基于SDL全链路卡点与安全左移的漏洞治理技术方案_v1.2.pptx")
NEW_PPTX = os.path.join(DOCS_DIR, "基于情报驱动与SDL全链路卡点的企业级漏洞治理技术方案_v1.2.pptx")
BACKUP_PPTX = (
    "/Users/michael/.gemini/antigravity/brain/7eb57130-4531-49a1-8322-5a5fa25c25bf/"
    "scratch/backup_v1.2_before_title_a.pptx"
)
NEW_FOOTER = "基于情报驱动与SDL全链路卡点的企业级漏洞治理技术方案 · 全链路产品与技术能力蓝图 · v1.2"


def main():
    src = BACKUP_PPTX if os.path.exists(BACKUP_PPTX) else OLD_PPTX
    prs = Presentation(src)
    assert len(prs.slides) == 14, f"Expected 14 slides, got {len(prs.slides)}"

    # 1. 更新第 1 页封面主标题、副标题、摘要、版本徽标与页脚
    s1 = prs.slides[0]
    replace_text_keep_style(
        s1.shapes[15],
        "基于情报驱动与SDL全链路卡点的\n企业级漏洞治理技术方案",
    )
    replace_text_keep_style(
        s1.shapes[16],
        "以安全情报为哨兵、以SDLC链路为骨架，构建「源头左移 · 过程卡点 · 运行兜底 · 实战闭环」治理体系",
    )
    replace_text_keep_style(
        s1.shapes[22],
        "覆盖需求编码 · 供应链 · 扫描审计 · 修复发布 · OS/镜像/中间件 · DaC规则 · 情报遥感与红黑/ASRC",
    )
    replace_text_keep_style(s1.shapes[24], "v1.2")
    replace_text_keep_style(s1.shapes[25], NEW_FOOTER)

    # 2. 更新第 2~13 页页脚
    for idx in range(1, 13):
        replace_text_keep_style(prs.slides[idx].shapes[12], NEW_FOOTER)

    prs.save(NEW_PPTX)
    if os.path.exists(OLD_PPTX) and OLD_PPTX != NEW_PPTX:
        os.remove(OLD_PPTX)
    print(f"Saved -> {NEW_PPTX} (14 slides)")


if __name__ == "__main__":
    main()
