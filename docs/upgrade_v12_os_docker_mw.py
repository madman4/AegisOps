#!/usr/bin/env python3
"""
基于用户手动调整后的 v1.2 原件进行无损增量升级：
1. 100% 保留用户已修改的 Slide 1 封面及已有页面版式与内容；
2. 补齐 操作系统(OS)层 与 Docker镜像/应用中间件(初始化、漏洞检测发现、批量修复) 两张深度专页；
3. 顺延后续页码 (08->10, 09->11, 10->12) 并同步更新第 2、3 页与第 13 页全链路矩阵。
"""

import os
import sys
from lxml import etree
from pptx import Presentation
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

# 复用现有辅助绘图与视觉常量
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from generate_sdl_vuln_governance_ppt import (
    A_NS,
    C_BORDER,
    C_CYAN,
    C_GREEN,
    C_NAVY,
    C_ORANGE,
    C_SLATE_DEEP,
    C_TEAL,
    C_TEXT_BODY,
    C_TEXT_MAIN,
    C_TEXT_MUTED,
    C_WHITE,
    CONTENT_RIBBONS,
    add_arrow_line,
    add_freeform,
    add_pill,
    add_rect,
    add_round_rect,
    add_text,
    apply_font_xml,
    rgb,
)

TARGET_PPTX = (
    "/Users/michael/Documents/ChatGPT/cve_vuln/docs/"
    "基于SDL全链路卡点与安全左移的漏洞治理技术方案_v1.2.pptx"
)
BACKUP_PPTX = (
    "/Users/michael/.gemini/antigravity/brain/7eb57130-4531-49a1-8322-5a5fa25c25bf/"
    "scratch/backup_user_v1.2.pptx"
)
FOOTER_V12 = "基于SDL全链路卡点与安全左移的企业级漏洞治理技术方案 · 全链路产品与技术能力蓝图 · v1.2"
FONT_NAME = "PingFang SC"


def replace_text_keep_style(shape, new_text):
    """在保留原有第一段/第一run字号、颜色、加粗与字体属性前提下替换文本。"""
    tf = shape.text_frame
    p0 = tf.paragraphs[0]
    r0 = p0.runs[0] if p0.runs else None
    fn = r0.font.name if (r0 and r0.font.name) else FONT_NAME
    fs = r0.font.size.pt if (r0 and r0.font.size) else 9.0
    bld = bool(r0.font.bold) if r0 else False
    col = str(r0.font.color.rgb) if (r0 and r0.font.color and r0.font.color.type is not None) else C_TEXT_BODY
    algn = p0.alignment
    ln_sp = p0.line_spacing

    # 清空多余段落
    for p in list(tf.paragraphs)[1:]:
        p._p.getparent().remove(p._p)
    p0.clear()

    lines = new_text.split("\n")
    for idx, line in enumerate(lines):
        p = p0 if idx == 0 else tf.add_paragraph()
        p.alignment = algn
        if ln_sp is not None:
            p.line_spacing = ln_sp
        r = p.add_run()
        r.text = line
        apply_font_xml(r, fn, fs, bold=bld, color_hex=col)


def add_chrome_v12(slide, num_str, title, subtitle):
    for idx, (ox, oy, cx, cy, col, pts) in enumerate(CONTENT_RIBBONS, start=2):
        add_freeform(slide, idx, ox, oy, cx, cy, col, pts)

    add_pill(
        slide, 0.50, 0.29, 0.48, 0.34, num_str,
        fill_hex=C_NAVY, text_hex=C_WHITE, font_name=FONT_NAME, font_size=11.0, bold=True, adj=24000,
    )
    add_text(
        slide, 1.08, 0.25, 11.75, 0.42, title,
        font_name=FONT_NAME, font_size=20.0, bold=True, color_hex=C_TEXT_MAIN, valign=MSO_ANCHOR.MIDDLE,
    )
    add_text(
        slide, 0.50, 0.72, 12.33, 0.25, subtitle,
        font_name=FONT_NAME, font_size=10.0, bold=False, color_hex="64748B", valign=MSO_ANCHOR.MIDDLE,
    )
    add_rect(slide, 0.50, 1.04, 12.33, 0.012, fill_hex=C_BORDER)
    add_rect(slide, 0.50, 7.00, 12.33, 0.012, fill_hex=C_BORDER)
    add_text(
        slide, 0.50, 7.08, 11.00, 0.24, FOOTER_V12,
        font_name=FONT_NAME, font_size=9.2, bold=False, color_hex="64748B", valign=MSO_ANCHOR.MIDDLE,
    )
    add_text(
        slide, 12.15, 7.08, 0.68, 0.24, num_str,
        font_name=FONT_NAME, font_size=11.0, bold=True, color_hex=C_NAVY, align=PP_ALIGN.RIGHT, valign=MSO_ANCHOR.MIDDLE,
    )


def build_three_col_page(slide, num_str, title, subtitle, cols, bottom_tag, bottom_txt):
    add_chrome_v12(slide, num_str, title, subtitle)
    cx = 0.50
    for num, c_title, c_sub, col, bg, bdr, wm_col, items, footer in cols:
        add_round_rect(slide, cx, 1.18, 3.96, 4.92, fill_hex=bg, line_hex=bdr)
        add_text(
            slide, cx + 2.86, 1.24, 1.00, 0.58, num,
            font_name=FONT_NAME, font_size=30.0, bold=True, color_hex=wm_col, align=PP_ALIGN.RIGHT,
        )
        add_pill(
            slide, cx + 0.16, 1.28, 1.72, 0.28, f"模块 {num}",
            fill_hex=col, text_hex=C_WHITE, font_name=FONT_NAME, font_size=8.8, bold=True,
        )
        add_text(
            slide, cx + 0.16, 1.62, 3.55, 0.28, c_title,
            font_name=FONT_NAME, font_size=12.5, bold=True, color_hex=C_TEXT_MAIN,
        )
        add_text(
            slide, cx + 0.16, 1.90, 3.55, 0.22, c_sub,
            font_name=FONT_NAME, font_size=8.8, bold=False, color_hex=col,
        )

        iy = 2.22
        for idx_s, it_title, it_desc in items:
            add_round_rect(slide, cx + 0.14, iy, 3.68, 1.10, fill_hex=C_WHITE, line_hex=bdr)
            add_pill(
                slide, cx + 0.24, iy + 0.10, 0.28, 0.28, idx_s,
                fill_hex=wm_col, text_hex=col, font_name=FONT_NAME, font_size=9.2, bold=True, adj=50000,
            )
            add_text(
                slide, cx + 0.60, iy + 0.10, 3.12, 0.26, it_title,
                font_name=FONT_NAME, font_size=10.0, bold=True, color_hex=C_TEXT_MAIN, valign=MSO_ANCHOR.MIDDLE,
            )
            add_text(
                slide, cx + 0.24, iy + 0.41, 3.48, 0.64, it_desc,
                font_name=FONT_NAME, font_size=8.2, bold=False, color_hex=C_TEXT_MUTED, line_spacing=1.18,
            )
            iy += 1.18

        add_pill(
            slide, cx + 0.14, 5.76, 3.68, 0.28, footer,
            fill_hex=C_WHITE, text_hex=col, font_name=FONT_NAME, font_size=8.1, bold=True, line_hex=bdr,
        )
        cx += 4.18

    add_arrow_line(slide, 4.46, 3.60, 4.68, 3.60, color_hex=C_NAVY, width_pt=1.8)
    add_arrow_line(slide, 8.64, 3.60, 8.86, 3.60, color_hex=C_CYAN, width_pt=1.8)

    add_round_rect(slide, 0.50, 6.22, 12.33, 0.66, fill_hex="F8FAFC", line_hex=C_BORDER)
    add_pill(
        slide, 0.64, 6.37, 1.84, 0.34, bottom_tag,
        fill_hex=C_SLATE_DEEP, text_hex=C_WHITE, font_name=FONT_NAME, font_size=9.0, bold=True,
    )
    add_text(
        slide, 2.62, 6.30, 10.08, 0.48, bottom_txt,
        font_name=FONT_NAME, font_size=9.1, bold=True, color_hex=C_TEXT_MAIN, valign=MSO_ANCHOR.MIDDLE,
    )


def populate_os_slide(slide):
    cols = [
        ("01", "OS 源头左移与精准体检", "黄金镜像 · OVAL比对 · 基线防漂移", C_NAVY, "F1F6FD", "D3E3F8", "DBEAFE",
         [("1", "黄金基础镜像与月度滚动重建",
           "统一维护安全加固后的 Linux / Windows / 信创 OS（麒麟/统信/OpenEuler）装机模板与精简基镜像，按月刷新补丁，杜绝“装机即带洞”。"),
          ("2", "OVAL 精准比对消除 Backport 误报",
           "通过 Agent/无代理采集精确内核与 RPM/DEB 包小版本，精准匹配 RHSA/OVAL 与信创安全公告，彻底消除常规漏扫导致的 Backport 假阳性。"),
          ("3", "CIS / 等保安全基线自动核查",
           "持续核查 SSH 禁 root 直登、口令复杂度、SUID 危险文件、ASLR/SELinux 启用及审计日志留存，发现配置漂移自动告警或基线自愈。")],
         "源头目标：新建主机/基础镜像高危 OS 漏洞 0 引入"),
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
    build_three_col_page(
        slide,
        "08",
        "操作系统层漏洞治理：黄金镜像、精准排障与零停机热修",
        "覆盖 Linux / Windows / 信创 OS 全生命周期，解决 Backport 误报、核心主机不敢重启与 EOL 停服系统三大难题",
        cols,
        "OS层产品与技术栈",
        "Packer/Harbor 黄金镜像  ·  离线 YUM/APT/WSUS/信创补丁私服  ·  OpenSCAP(OVAL)/HIDS  ·  kpatch/syscare 内核热修  ·  Ansible批修回滚  ·  微隔离",
    )


def populate_docker_mw_slide(slide):
    cols = [
        ("01", "安全初始化与黄金底座", "Docker基镜像 · 中间件模板 · IaC门禁", C_NAVY, "F1F6FD", "D3E3F8", "DBEAFE",
         [("1", "Docker 安全基镜像与构建加固",
           "统一提供 Distroless / Alpine / 信创精简基镜像，固化非 root 运行(USER)、只读根文件系统、禁特权及 Multi-stage 多阶段构建，阻断基础层带洞。"),
          ("2", "应用中间件安全初始化模板",
           "覆盖 Nginx/Tomcat/Redis/Kafka/MySQL/ES/Nacos/WebLogic，初始化即禁默认口令与匿名访问、强制鉴权与 TLS 加密、隐藏 Banner 并最小权限运行。"),
          ("3", "IaC / Helm 初始化配置强卡点",
           "通过 Ansible Role / Helm Chart 标准化交付中间件与容器编排；CI 阶段由 Hadolint / Checkov / Trivy Config 拦截不合规 Dockerfile 与弱配置。")],
         "初始化目标：镜像与中间件“交付即合规”，消除默认弱配置"),
        ("02", "全域漏洞检测与精准发现", "镜像分层扫 · 200+指纹 · 实例定界", C_CYAN, "EEF8FD", "CAE8F7", "E0F2FE",
         [("1", "Docker 镜像全周期分层扫描",
           "覆盖 CI 构建拦截、Harbor 制品库定时重扫（新 CVE 爆发自动重评）与运行态镜像比对，穿透 OS 包与语言依赖实现全栈漏洞检出。"),
          ("2", "中间件运行态指纹与深度探查",
           "融合进程/端口/Banner/配置文件多维指纹（覆盖 200+ 主流中间件），精准发现小版本漏洞、未授权访问、弱口令、默认后台与高危反序列化。"),
          ("3", "镜像–Pod–主机实例秒级定界",
           "打通镜像 Digest、K8s Workload 与主机实例映射台账，新漏洞披露时秒级锁定受影响集群、命名空间、中间件节点与责任人。")],
         "检测能力：Trivy/Harbor + 200+中间件指纹引擎 + Nuclei/PoC验证"),
        ("03", "自动化批量修复与灰度回滚", "基镜像联动 · Ansible/Operator · 探活", C_GREEN, "EEF9F3", "C6EBD8", "DCFAE8",
         [("1", "Docker 镜像“基镜像联动重建”批修",
           "安全基镜像升级后，CI/CD 自动触发下游依赖该镜像的业务镜像批量重建、Cosign 重签并经 K8s RollingUpdate 滚动替换，严禁进容器手工改包。"),
          ("2", "中间件 Ansible / Operator 批量修复",
           "物理机/VM 中间件由 Ansible Playbook 分批执行配置加固或小版本升级；K8s 有状态中间件通过 Operator 自动化滚动升级与配置热重载。"),
          ("3", "灰度护栏、健康探活与一键回滚",
           "批修前自动备份原配置与保留上一可信镜像，按「1%→10%→全量」灰度推进并自动探活，异常秒级回滚；暂不可升由 WAF/RASP 虚拟补丁兜底。")],
         "修复能力：CI基镜像联动重建 + K8s滚动更新 + Ansible/Operator批修"),
    ]
    build_three_col_page(
        slide,
        "09",
        "Docker镜像与应用中间件安全治理：初始化、检测与批量修复",
        "围绕容器镜像与 Nginx/Tomcat/Redis/Kafka/Nacos 等核心中间件，构建“安全初始化 → 多维漏洞发现 → 自动化灰度批修”全链路闭环",
        cols,
        "镜像与中间件产品栈",
        "Harbor可信仓库 · Trivy/Hadolint/Checkov · Ansible Role/Helm初始化模板 · 200+中间件指纹与Nuclei · CI联动重建与Operator批量修复",
    )


def update_matrix_slide_13(slide):
    # 更新页码 10 -> 12
    replace_text_keep_style(slide.shapes[7], "12")
    replace_text_keep_style(slide.shapes[13], "12")
    replace_text_keep_style(
        slide.shapes[9],
        "梳理SDL全链路（含应用代码、OS、Docker镜像与中间件）卡点标准与产品能力，并给出三阶段演进路线",
    )

    # 清除原 6 行表格（shapes 14..68），重绘为 7 行紧凑表
    spTree = slide.shapes._spTree
    for sh in list(slide.shapes)[14:69]:
        spTree.remove(sh._element)

    # 在原位置 (0.50, 1.15, 12.33, 3.70) 重绘 7 行表
    add_round_rect(slide, 0.50, 1.15, 12.33, 3.70, fill_hex=C_WHITE, line_hex="CBD5E1")
    add_rect(slide, 0.50, 1.15, 12.33, 0.36, fill_hex=C_NAVY)

    cols_meta = [
        ("SDL 治理域", 0.64, 1.98),
        ("核心卡点与准出红线", 2.66, 2.72),
        ("核心技术能力", 5.44, 2.72),
        ("代表产品 / 开源生态", 8.22, 2.64),
        ("预期治理成效", 10.92, 1.86),
    ]
    for h_txt, hx, hw in cols_meta:
        add_text(slide, hx, 1.16, hw, 0.34, h_txt, font_name=FONT_NAME, font_size=9.2, bold=True, color_hex=C_WHITE, valign=MSO_ANCHOR.MIDDLE)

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
        ("5. OS/Docker与中间件治理", "G6：基镜像与中间件初始化100%合规；EOL微隔离清零",
         "OVAL消误报、kpatch热修、CI联动重建、Ansible/Operator批修",
         "Harbor/Trivy、Packer、OpenSCAP、kpatch、Ansible", "零停机批修与初始化即合规", C_TEAL),
        ("6. 代码与运行规则审计", "规则误报率<5%；//NOSONAR 绕过注解100%审计",
         "DaC规则版本化、Error/Warn门禁、TP/FP有效率与僵尸审计",
         "SonarQube、Semgrep Pro、OPA、统一DaC规则中心", "规则持续保鲜与防恶意绕过", C_SLATE_DEEP),
        ("7. 情报应急 & 攻防众测", "7×24预警；高热0day 10m止血；常态红黑对抗与ASRC闭环",
         "TIP遥感、SBOM+OS/中间件碰撞、SOAR协同、红黑、ASRC众测",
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
            add_text(slide, hx, ry + 0.02, hw, 0.43, v_txt, font_name=FONT_NAME, font_size=7.9, bold=v_b, color_hex=v_c, valign=MSO_ANCHOR.MIDDLE, line_spacing=1.10)
        ry += 0.475

    # 定位下方 Phase 2 / Phase 3 文本框并更新内容（不破坏原形状顺序）
    for sh in slide.shapes:
        if sh.has_text_frame:
            t = sh.text_frame.text.strip()
            if t.startswith("• 上线安全需求基线"):
                replace_text_keep_style(
                    sh,
                    "• 上线需求基线、STRIDE建模、统一SDK、IDE插件与安全大使。\n"
                    "• 落地Docker/中间件初始化模板、Cosign签名与OPA准入。\n"
                    "• 上线OS黄金镜像、Ansible/Operator批修与DaC规则审计。",
                )
            elif t.startswith("• 打通全网TIP情报遥感"):
                replace_text_keep_style(
                    sh,
                    "• 打通全网TIP情报遥感 × SBOM/OS/中间件指纹秒级碰撞。\n"
                    "• 落地SOAR应急作战室与三阶段止血，常态开展红黑/ASRC。\n"
                    "• 引入AI辅助研判、自动生成修复PR与Nuclei/Sigma检测规则。",
                )


def main():
    # 读取用户已手动编辑的原 v1.2
    src_path = BACKUP_PPTX if os.path.exists(BACKUP_PPTX) else TARGET_PPTX
    prs = Presentation(src_path)
    assert len(prs.slides) == 12, f"Expected 12 slides in base v1.2, got {len(prs.slides)}"

    # 1. Slide 1 (index 0): 100% 保持不动！
    # 2. Slide 2 (index 1): 温和增量补充 OS / Docker / 中间件关键词
    s2 = prs.slides[1]
    replace_text_keep_style(
        s2.shapes[54],
        "0day盲查数天；应用/OS/中间件未溯源批修，导致漏洞反复复发。",
    )
    replace_text_keep_style(
        s2.shapes[88],
        "自研SBOM + 外包VEX + OS/Docker/中间件指纹，秒级定界",
    )

    # 3. Slide 3 (index 2): 温和增量补充 OS / Docker / 中间件治理能力
    s3 = prs.slides[2]
    replace_text_keep_style(
        s3.shapes[55],
        "• 主机/Docker/中间件\n• OS补丁/内核热修\n• 初始化加固与应急",
    )
    replace_text_keep_style(
        s3.shapes[119],
        "• Cosign签名 + OPA验签 + 镜像/中间件安全初始化\n"
        "• OVAL/Docker镜像/200+中间件指纹与有毒组合体检\n"
        "• kpatch热修/Ansible与CI联动批修 + RASP/WAF止血",
    )
    replace_text_keep_style(
        s3.shapes[149],
        "CodeQL/Trivy/洞态IAST · Cosign/OPA ·\nOS黄金镜像 · kpatch/Ansible · 中间件指纹/RASP",
    )

    # 4. 原 Slide 9 (index 8), Slide 10 (index 9), Slide 11 (index 10) 页码顺延
    for orig_idx, new_num in [(8, "10"), (9, "11")]:
        sl = prs.slides[orig_idx]
        replace_text_keep_style(sl.shapes[7], new_num)
        replace_text_keep_style(sl.shapes[13], new_num)

    # 更新原 Slide 11（现将变为第 13 页，序号 12）
    update_matrix_slide_13(prs.slides[10])

    # 5. 新增两页（OS层治理 08、Docker与中间件治理 09），并移动到索引 8 与 9
    blank_layout = prs.slides[1].slide_layout
    s_os = prs.slides.add_slide(blank_layout)
    populate_os_slide(s_os)

    s_docker_mw = prs.slides.add_slide(blank_layout)
    populate_docker_mw_slide(s_docker_mw)

    sldIdLst = prs.slides._sldIdLst
    # 当前末尾两项为 s_os (-2) 与 s_docker_mw (-1)，插到 index 8 之前
    el_mw = sldIdLst[-1]
    el_os = sldIdLst[-2]
    sldIdLst.remove(el_mw)
    sldIdLst.remove(el_os)
    sldIdLst.insert(8, el_os)
    sldIdLst.insert(9, el_mw)

    prs.save(TARGET_PPTX)
    print(f"Upgraded {TARGET_PPTX} -> {len(prs.slides)} slides (Slide 1 preserved 100%)")


if __name__ == "__main__":
    main()
