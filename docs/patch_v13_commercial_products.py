# -*- coding: utf-8 -*-
"""v1.2 -> v1.3：将方案中的开源工具替换为国内外主流商用产品（含 EDR/CNAPP/ASPM/TIP/SOAR 等）。
只在原有文本框内原位替换文字，保留版式、字号、颜色与用户手工修改。"""
import shutil
from pptx import Presentation
from upgrade_v12_os_docker_mw import replace_text_keep_style

SRC = "基于情报驱动与SDL全链路卡点的企业级漏洞治理技术方案_v1.2.pptx"
DST = "基于情报驱动与SDL全链路卡点的企业级漏洞治理技术方案_v1.3.pptx"

# ---- 整框重写：(slide_no, shape_idx, 原文前缀校验, 新文本) ----
FULL = [
    # S3 总体架构
    (3, 102, "研发左移工具链", "研发左移工具链（国内外商用产品）"),
    (3, 103, "Threat Dragon", "IriusRisk建模 · Checkmarx/代码卫士IDE插件 ·\nGitLab Ultimate · JFrog · Black Duck/悬镜源鉴"),
    (3, 106, "检测、发布", "检测、发布与运行防护产品栈"),
    (3, 107, "CodeQL", "Fortify/Contrast/灵脉IAST · Prisma Cloud ·\nQualys/绿盟RSAS · CrowdStrike/天擎EDR · RASP"),
    (3, 111, "DaC规则中心", "DaC规则中心 · 微步TIP/Recorded Future ·\nXSOAR/安恒SOAR · 永信至诚靶场 · 补天/漏洞盒子"),
    # S4 源头左移
    (4, 49, "能力支撑", "能力支撑：统一安全SDK + Checkmarx / 代码卫士 IDE插件"),
    # S5 供应链
    (5, 46, "Gitleaks", "GitGuardian/代码卫士\nPush前密钥秒级拦截"),
    (5, 51, "Syft", "Black Duck/悬镜源鉴\n递归提取依赖与OS层"),
    (5, 56, "Nexus", "JFrog/Nexus Pro代理\n隔离公网投毒与脏包"),
    (5, 66, "Dependency-Track", "Snyk/奇安信开源卫士\n秒级响应0day精准定界"),
    (5, 69, "• 代码托管", "• 代码托管与防泄密：GitLab Ultimate / 极狐GitLab / 华为云CodeArts / GitGuardian\n• 制品与SBOM治理：JFrog Artifactory+Xray / Sonatype / Black Duck / Snyk / 悬镜源鉴"),
    # S6 纵深检测
    (6, 36, "推荐产品", "推荐商用产品（国外 / 国内）："),
    (6, 46, "推荐产品", "推荐商用产品（国外 / 国内）："),
    (6, 56, "推荐产品", "推荐商用产品（国外 / 国内）："),
    (6, 66, "推荐产品", "推荐商用产品与服务："),
    (6, 37, "Semgrep", "Checkmarx / Fortify / Coverity / 奇安信代码卫士 / 开源网安CodeSec"),
    (6, 47, "Trivy", "Black Duck / Snyk / JFrog Xray / 悬镜源鉴 / 奇安信开源卫士"),
    (6, 57, "洞态IAST", "Contrast / Burp Enterprise / AppScan / 悬镜灵脉IAST / 长亭洞鉴"),
    (6, 67, "安全专家", "奇安信/长亭/安恒专家审计服务 + Checklist + 自定义规则 + PoC回归"),
    # S7 闭环消缺
    (7, 60, "DefectDojo", "ArmorCode / Apiiro ASPM\n奇安信/绿盟漏洞管理平台"),
    (7, 64, "Jira", "ServiceNow / Jira / 飞书 / 钉钉\n状态回调与SLA超时自动升级"),
    # S8 发布与运行
    (8, 27, "产品能力", "产品能力：GitLab/CodeArts门禁 · JFrog制品库 · Cosign签名 · Prisma Cloud/青藤蜂巢准入"),
    (8, 41, "产品能力", "产品能力：Wiz CNAPP · CrowdStrike/奇安信天擎/青藤EDR · Tenable/绿盟RSAS · 云鲨RASP"),
    # S9 OS层
    (9, 66, "在内核", "依托 CrowdStrike Falcon / 奇安信天擎 / 青藤万相等 EDR，在内核与系统调用层实时拦截 DirtyPipe 等提权、进程注入与反弹 Shell，为遗留系统筑最后防线。"),
    (9, 72, "Packer", "Red Hat Satellite/麒麟/统信补丁源  ·  Qualys/Tenable/绿盟RSAS  ·  kpatch/syscare 热修  ·  Ansible AAP批修  ·  CrowdStrike/天擎EDR  ·  青藤/Illumio微隔离"),
    # S10 镜像与中间件
    (10, 49, "检测能力", "检测能力：JFrog Xray / 青藤蜂巢 + 中间件指纹 + PoC验证"),
    (10, 72, "Harbor", "JFrog/阿里云ACR企业版  ·  Prisma Cloud/Aqua/青藤蜂巢/小佑镜界  ·  Tenable/绿盟中间件基线  ·  Ansible AAP/蓝鲸批修  ·  Operator"),
    # S11 规则治理
    (11, 59, "SonarQube", "SonarQube Enterprise · Checkmarx · Semgrep Pro · DaC规则中心 · Splunk/奇安信NGSOC · 雷池/F5 WAF"),
    # S13 矩阵
    (13, 40, "代表产品", "代表商用产品（国内外）"),
    (13, 48, "Jira", "IriusRisk、Jira、Checkmarx/代码卫士IDE插件"),
    (13, 56, "GitLab", "GitLab Ultimate、JFrog、Black Duck、Snyk、悬镜源鉴"),
    (13, 64, "CodeQL", "Checkmarx、Fortify、代码卫士、Contrast、灵脉IAST"),
    (13, 72, "ASOC", "ArmorCode/ASPM、ServiceNow/Jira、Prisma Cloud准入"),
    (13, 80, "Harbor", "Qualys/RSAS、CrowdStrike/天擎EDR、Ansible"),
    (13, 88, "SonarQube", "SonarQube Ent.、Semgrep Pro、Splunk、雷池/F5 WAF"),
    (13, 96, "AegisOps", "AegisOps/微步TIP、XSOAR/安恒SOAR、永信至诚、补天"),
]

# ---- run 级局部替换：(slide_no, shape_idx, old, new) ----
PARTIAL = [
    (3, 65, "Gitleaks密钥拦截 + CycloneDX SBOM台账", "GitGuardian密钥拦截 + Black Duck SBOM台账"),
    (3, 77, "kpatch热修/Ansible与CI联动批修 + RASP/WAF止血", "kpatch热修/Ansible批修 + EDR/RASP/WAF止血"),
    (4, 62, "OWASP Threat Dragon / IriusRisk模板库", "IriusRisk / Microsoft TMT 商用模板库"),
    (10, 30, "Hadolint / Checkov / Trivy Config", "Prisma Cloud / Snyk IaC / 青藤蜂巢"),
    (12, 38, "Suricata IDS、Sigma日志及 AgenticSOC", "NDR/IDS、EDR 与 SIEM 日志及 AgenticSOC"),
    (13, 22, "(Gitleaks)", "(GitGuardian)"),
]


def run_replace(shape, old, new):
    for p in shape.text_frame.paragraphs:
        for r in p.runs:
            if old in r.text:
                r.text = r.text.replace(old, new)
                return True
    return False


def main():
    shutil.copyfile(SRC, DST)
    prs = Presentation(DST)
    slides = list(prs.slides)

    for sn, idx, prefix, text in FULL:
        sh = slides[sn - 1].shapes[idx]
        assert prefix in sh.text_frame.text, (sn, idx, sh.text_frame.text[:40])
        replace_text_keep_style(sh, text)

    for sn, idx, old, new in PARTIAL:
        sh = slides[sn - 1].shapes[idx]
        assert run_replace(sh, old, new), (sn, idx, old)

    # 版本号 v1.2 -> v1.3
    for s in slides:
        for sh in s.shapes:
            if sh.has_text_frame and "v1.2" in sh.text_frame.text:
                for p in sh.text_frame.paragraphs:
                    for r in p.runs:
                        r.text = r.text.replace("v1.2", "v1.3")

    prs.save(DST)
    print("saved", DST)


if __name__ == "__main__":
    main()
