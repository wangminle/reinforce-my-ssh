#!/usr/bin/env python3
"""task-list.md 台账门禁（`check`）：预览级 Markdown 与台账一致性检查。

规则：
- 表内空行 / 游离的表格行必须失败；
- 表格单元格裸 HTML 必须失败：标签、注释、声明、处理指令与 CDATA；
  代码跨度内的示例标签与反斜杠转义的 `<` 不算；
- 反引号代码跨度未按 CommonMark 闭合必须失败：起始与闭合反引号串必须等长，
  双反引号可包裹单反引号或标签，反斜杠可转义代码跨度外的反引号；
- 围栏代码块里的示例表格不算真实表；
- 台账一致性：ID 唯一、动作/状态枚举合法、时间格式合法、列数一致、
  章节不重复、[[ID]] 引用不悬空。

用法：python3 tests/check-task-list.py [台账路径，默认 task-list.md]
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACTIONS = {"修复", "开发", "优化", "调整", "规划", "检查", "文档", "运维"}
STATUSES = {"待修复", "待办", "待开发", "进行中", "已完成", "已修复", "已关闭", "已解决", "-"}
TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$")
HTML_RE = re.compile(r"</?[A-Za-z][^>]*>")
# 注释、CDATA 与声明/处理指令同样是裸 HTML；声明与处理指令须有闭合的 >。
HTML_OTHER_RE = re.compile(r"<!--|<!\[CDATA\[|<\?[^>]*\>|<![A-Za-z]+[ \t\r\n][^>]*\>")
FENCE_RE = re.compile(r"(`{3,}|~{3,})(.*)$")
UNSET = "\x00"


def split_cells(line):
    text = line.strip()
    if text.startswith("|"):
        text = text[1:]
    if text.endswith("|"):
        text = text[:-1]
    return [cell.strip() for cell in re.split(r"(?<!\\)\|", text)]


def code_spans(text):
    """按 CommonMark 扫描等长反引号代码跨度，返回 (未闭合起点列表, 跨度列表)。

    反斜杠转义只在代码跨度外生效；与起始串长度不同的反引号是跨度内的普通内容，
    所以 `` ` `` 这类双反引号包裹不会与单反引号串互相配对。
    """
    errors, spans = [], []
    size, index = len(text), 0
    while index < size:
        char = text[index]
        if char == "\\":
            index += 2
        elif char != "`":
            index += 1
        else:
            start = index
            while index < size and text[index] == "`":
                index += 1
            width = index - start
            probe = index
            while True:
                probe = text.find("`", probe)
                if probe == -1:
                    errors.append(start)
                    break
                end = probe
                while end < size and text[end] == "`":
                    end += 1
                if end - probe == width:
                    spans.append((start, end))
                    index = end
                    break
                probe = end
    return errors, spans


def strip_code_spans(text):
    """把已闭合的代码跨度替换为占位符，供裸 HTML 检查跳过其中的示例标签。"""
    plain, cursor = [], 0
    for start, end in code_spans(text)[1]:
        plain.append(text[cursor:start])
        plain.append(UNSET)
        cursor = end
    plain.append(text[cursor:])
    return "".join(plain)


def bare_html(text):
    """返回文本中首个裸 HTML 片段；反斜杠转义的 < 是普通文本，不构成标签。"""
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == "<":
            match = HTML_RE.match(text, index) or HTML_OTHER_RE.match(text, index)
            if match:
                return match.group(0)
        index += 1
    return None


def unfenced_lines(lines):
    """剔除围栏代码块（``` 或 ~~~，可缩进至多 3 格）及其内容。"""
    result, fence, width = [], None, 0
    for number, line in enumerate(lines, 1):
        stripped = line.lstrip(" ")
        mark = FENCE_RE.match(stripped)
        opens = bool(mark and len(line) - len(stripped) <= 3
                     and (mark.group(1)[0] == "~" or "`" not in mark.group(2)))
        if fence is None:
            if opens:
                fence, width = mark.group(1)[0], len(mark.group(1))
            else:
                result.append((number, line))
        elif opens and mark.group(1)[0] == fence and len(mark.group(1)) >= width and not mark.group(2).strip():
            fence = None
    return result


def check(text, path):
    errors = []
    warnings = []
    body = unfenced_lines(text.splitlines())
    tables = []

    # 1) 表格结构：游离行、空行（把同一张表切成两段）、列数、单元格裸 HTML 与未闭合跨度
    current = None
    for number, line in body + [(None, "")]:
        if number is not None and line.strip().startswith("|"):
            current = current or {"start": number, "rows": []}
            current["rows"].append((number, line))
            continue
        if current is not None:
            tables.append(current)
            current = None

    for table in tables:
        rows = table["rows"]
        if len(rows) < 2:
            errors.append("%s:%d 表格缺少分隔行" % (path, rows[0][0]))
            continue
        header_cells = split_cells(rows[0][1])
        separator = split_cells(rows[1][1])
        if not all(set(cell) <= set("-: ") and cell for cell in separator):
            errors.append("%s:%d 表格第二行不是合法分隔行" % (path, rows[1][0]))
        for number, line in rows:
            cells = split_cells(line)
            if len(cells) != len(header_cells):
                errors.append("%s:%d 表格列数 %d 与表头 %d 不一致" % (path, number, len(cells), len(header_cells)))
            for cell in cells:
                # GFM 先按竖线切分单元格再解析行内代码，代码跨度不能跨单元格闭合。
                if code_spans(cell)[0]:
                    errors.append("%s:%d 单元格反引号代码跨度未闭合（CommonMark 等长反引号串）" % (path, number))
                bare = bare_html(strip_code_spans(cell))
                if bare:
                    errors.append("%s:%d 单元格含裸 HTML：%s" % (path, number, bare[:40]))

    # 2) 表格外文本的代码跨度：按连续非空行组成的段落扫描（跨度可跨行，不能跨空行）
    table_lines = {number for table in tables for number, _ in table["rows"]}
    paragraph = []
    for number, line in body + [(None, "")]:
        if number is not None and number not in table_lines and line.strip():
            paragraph.append((number, line))
            continue
        if paragraph:
            joined = "\n".join(item[1] for item in paragraph)
            starts = [0]
            for item in paragraph[:-1]:
                starts.append(starts[-1] + len(item[1]) + 1)
            for offset in code_spans(joined)[0]:
                line_number = max(item[0] for item, start in zip(paragraph, starts) if start <= offset)
                errors.append("%s:%d 行内反引号代码跨度未闭合（CommonMark 等长反引号串）" % (path, line_number))
            paragraph = []

    # 3) 章节不重复
    headings = {}
    for number, line in body:
        if line.startswith("## "):
            name = line[3:].strip()
            if name in headings:
                errors.append("%s:%d 章节重复：%s（另见第 %d 行）" % (path, number, name, headings[name]))
            headings[name] = number

    # 4) 台账一致性：ID 唯一、枚举、时间、悬空引用
    known = {}
    references = []
    for table in tables:
        header_cells = split_cells(table["rows"][0][1])
        if "ID" not in header_cells:
            continue
        columns = {name: index for index, name in enumerate(header_cells)}
        for number, line in table["rows"][2:]:
            cells = split_cells(line)
            if len(cells) != len(header_cells):
                continue
            ident = cells[columns["ID"]]
            if not re.fullmatch(r"(BUG|ADJ|DEV|TST|DOC|OPS|CHK)-\d{3}", ident):
                errors.append("%s:%d 非法 ID：%s" % (path, number, ident))
                continue
            if ident in known:
                errors.append("%s:%d 重复 ID：%s（首次见第 %d 行）" % (path, number, ident, known[ident]))
            known[ident] = number
            if "动作" in columns:
                action = cells[columns["动作"]]
                if action not in ACTIONS:
                    errors.append("%s:%d 动作枚举非法：%s" % (path, number, action))
            if "状态" in columns:
                status = cells[columns["状态"]]
                if status not in STATUSES:
                    errors.append("%s:%d 状态枚举非法：%s" % (path, number, status))
            for column in ("发现时间", "完成时间"):
                if column in columns:
                    value = cells[columns[column]]
                    if value != "-" and not TIME_RE.fullmatch(value):
                        errors.append("%s:%d %s 格式非法：%s" % (path, number, column, value))
            if "备注" in columns:
                for match in re.findall(r"\[\[([A-Z]+-\d{3})\]\]", cells[columns["备注"]]):
                    references.append((number, match))
            if "问题描述" in columns:
                for match in re.findall(r"\[\[([A-Z]+-\d{3})\]\]", cells[columns["问题描述"]]):
                    references.append((number, match))
            if "事项" in columns:
                for match in re.findall(r"\[\[([A-Z]+-\d{3})\]\]", cells[columns["事项"]]):
                    references.append((number, match))
    for number, target in references:
        if target not in known:
            errors.append("%s:%d 悬空引用：[[%s]] 未定义" % (path, number, target))

    return errors, warnings


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    path = Path(argv[0]) if argv else ROOT / "task-list.md"
    target = path if path.is_absolute() else ROOT / path
    text = target.read_text(encoding="utf-8")
    errors, warnings = check(text, str(path))
    for warning in warnings:
        print("WARN " + warning)
    for error in errors:
        print("FAIL " + error)
    ids = len(set(re.findall(r"(?:BUG|ADJ|DEV|TST|DOC|OPS|CHK)-\d{3}", text)))
    if errors:
        print("台账门禁失败：%d 个问题（识别 %d 个 ID）" % (len(errors), ids))
        return 1
    print("台账门禁通过：未发现表内空行/裸 HTML/未闭合反引号/ID 或枚举问题（识别 %d 个 ID）" % ids)
    return 0


if __name__ == "__main__":
    sys.exit(main())
