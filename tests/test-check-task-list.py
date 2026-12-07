"""tests/check-task-list.py 的门禁自测：CommonMark 等长反引号跨度、表内空行与裸 HTML。

仓库门禁必须独立拦截表内空行、裸 <div> 与未闭合双反引号，并放行围栏示例与合法代码跨度。
运行：python3 tests/run-tests.py
"""
import contextlib
import importlib.util
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("check_task_list", ROOT / "tests" / "check-task-list.py")
gate = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = gate
_spec.loader.exec_module(gate)

HEAD = ("| ID | 动作 | 事项 | 发现时间 | 完成时间 | 状态 | 备注 |\n"
        "| --- | --- | --- | --- | --- | --- | --- |\n")
ROW = "| CHK-001 | 检查 | 示例事项 | 2026-12-07 20:00 | - | 待办 | %s |\n"


def errors_of(text):
    return "\n".join(gate.check(text, "ledger.md")[0])


class TestCommonMarkCodeSpans(unittest.TestCase):
    def test_equal_width_runs_close_each_other(self):
        self.assertEqual(gate.code_spans("`a` ``b`` ```c```"), ([], [(0, 3), (4, 9), (10, 17)]))

    def test_double_backticks_wrap_single_backtick_and_tags(self):
        for text in ("`` ` ``", "``<div>``", "``a`b``", "a `` ` `` b `c`", "\\` 不是起始 `x`"):
            with self.subTest(text=text):
                self.assertEqual(gate.code_spans(text)[0], [])

    def test_unclosed_single_and_double_runs_are_reported(self):
        for text in ("说明 ``未闭合", "说明 `未闭合", "``a`", "`x``"):
            with self.subTest(text=text):
                self.assertGreaterEqual(len(gate.code_spans(text)[0]), 1)

    def test_strip_keeps_html_outside_spans_only(self):
        self.assertIsNone(gate.HTML_RE.search(gate.strip_code_spans("``<div>`` `<br>`")))
        self.assertEqual(gate.HTML_RE.search(gate.strip_code_spans("`<br>` <div>")).group(0), "<div>")


class TestGateDecisions(unittest.TestCase):
    def assert_rejected(self, text, *needles):
        report = errors_of(text)
        for needle in needles:
            self.assertIn(needle, report)

    def test_clean_ledger_passes(self):
        self.assertEqual(errors_of("## 检查事项\n\n" + HEAD + ROW % "无"), "")

    def test_fenced_examples_are_not_real_tables_or_spans(self):
        example = ("## 示例\n\n" + HEAD + ROW % "见下方围栏示例" + "\n\n"
                   "```text\n"
                   "| ID | 动作 |\n"
                   "\n"
                   "| --- |\n"
                   "| <div> |\n"
                   "``未闭合示例\n"
                   "```\n")
        self.assertEqual(errors_of(example), "")
        tilde = "~~~\n| a |\n\n| <b> `` |\n~~~\n"
        self.assertEqual(errors_of(tilde), "")

    def test_backtick_fence_without_backticks_in_info_string_opens(self):
        self.assertEqual(errors_of("```python\n|\n```\n"), "")

    def test_bare_html_in_cell_is_rejected(self):
        self.assert_rejected(HEAD + ROW % "结果 <div class=\"x\">broken</div>", "裸 HTML")

    def test_comments_declarations_and_escaped_tags(self):
        # HTML 注释、声明、处理指令与 CDATA 同样会被渲染成原始 HTML。
        for cell in ("<!-- 隐藏备注 -->", "a <!-- 未闭合注释", "<!DOCTYPE html>", "<?php echo 1; ?>",
                     "<![CDATA[x]]>", "\\\\<div>"):
            with self.subTest(cell=cell):
                self.assert_rejected(HEAD + ROW % cell, "裸 HTML")
        # 反斜杠转义的 < 是普通文本；比较符与表情不算标签。
        for cell in ("转义 \\<div> 不是标签", "\\<!-- 不是注释 -->", "a < b > c", "分数 <3", "a \\<!---->"):
            with self.subTest(cell=cell):
                self.assertEqual(errors_of(HEAD + ROW % cell), "")

    def test_html_inside_code_span_is_accepted(self):
        self.assertEqual(errors_of(HEAD + ROW % "输出 ``<div>`` 与 `<br>` 标签"), "")

    def test_unclosed_double_backtick_in_cell_is_rejected(self):
        self.assert_rejected(HEAD + ROW % "等长 `` 未闭合", "未闭合")

    def test_unclosed_single_backtick_in_cell_is_rejected(self):
        self.assert_rejected(HEAD + ROW % "单个 ` 未闭合", "未闭合")

    def test_even_backtick_count_can_still_be_unclosed(self):
        # 旧实现按奇偶计数会放过这一行：两段双反引号加一段单反引号，共 5 个以上仍可能为偶数。
        self.assert_rejected(HEAD + ROW % "``a`` ``b` ``c``", "未闭合")

    def test_legal_mixed_width_spans_are_not_false_rejected(self):
        self.assertEqual(errors_of(HEAD + ROW % "`` ` `` 与 `code` 与 ``a`b``"), "")

    def test_blank_line_inside_table_is_rejected(self):
        self.assert_rejected("## 检查事项\n\n" + HEAD + ROW % "甲" + "\n" + ROW % "乙", "分隔行")

    def test_code_span_cannot_close_across_cells(self):
        # GFM 先按竖线切分单元格；代码跨度里的竖线必须转义，否则两侧单元格都是未闭合跨度。
        self.assert_rejected(HEAD + "| CHK-001 | 检查 | `a | b` | 2026-12-07 20:00 | - | 待办 | 无 |\n", "未闭合")

    def test_escaped_pipes_inside_code_span_stay_in_one_cell(self):
        self.assertEqual(errors_of(HEAD + ROW % "`a \\| b` 合法"), "")

    def test_unclosed_span_in_paragraph_names_the_opening_line(self):
        self.assertIn("ledger.md:3 行内反引号代码跨度未闭合", errors_of("## 说明\n\n第一行 ``未闭合\n第二行\n"))

    def test_span_may_wrap_across_lines_but_not_blank_lines(self):
        self.assertEqual(errors_of("## 说明\n\n第一行 ``跨行\n第二行`` 结束\n"), "")
        self.assertIn("未闭合", errors_of("## 说明\n\n第一行 ``跨行\n\n第二行`` 结束\n"))

    def test_ledger_consistency_rules_are_kept(self):
        bad = ("## 检查事项\n\n" + HEAD
               + "| CHK-001 | 执行 | 示例 | 2026-12-07 20:00 | - | 待办 | 引用 [[CHK-009]] |\n"
               + "| CHK-001 | 检查 | 示例 | 2026-12-07 20:00 | - | 待办 | 无 |\n")
        self.assert_rejected(bad, "动作枚举非法", "重复 ID", "悬空引用")


class TestGateCli(unittest.TestCase):
    def test_cli_exit_codes_and_messages(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "task-list.md"
            def run(text):
                target.write_text("## 检查事项\n\n" + HEAD + ROW % text, encoding="utf-8")
                with contextlib.redirect_stdout(io.StringIO()):
                    return gate.main([str(target)])

            self.assertEqual(run("裸 <div> 与 `` 未闭合"), 1)
            self.assertEqual(run("无"), 0)

    def test_repository_ledger_passes_repository_gate(self):
        ledger = ROOT / "task-list.md"
        if not ledger.is_file():
            self.skipTest("仓库内没有 task-list.md")
        self.assertEqual(gate.main([str(ledger)]), 0)


if __name__ == "__main__":
    unittest.main()
