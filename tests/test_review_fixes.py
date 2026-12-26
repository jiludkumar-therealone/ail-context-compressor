"""Regression tests for the PR #11 review blockers and UX fixes."""
import inspect
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

import ail_mcp
from tests.test_mcp import in_temp_dir


class ReDoSTests(unittest.TestCase):
    def test_large_crafted_log_line_parses_quickly(self):
        payload = "!AILv1\n@LOG !old(reason) -> ^new|reopen_when(" + ("a|" * 100_000)
        self.assertGreater(len(payload), 200_000)
        start = time.perf_counter()
        with self.assertRaises(ValueError):
            ail_mcp.parse(payload)
        self.assertLess(time.perf_counter() - start, 0.1)


class FlagReopenSecurityTests(unittest.TestCase):
    def test_flag_output_redacts_tokens_and_url_credentials(self):
        token = "ghp" + "_" + ("A" * 36)
        secret = "Fake" + "Lock" + "Pass"
        payload = "!AILv1\n@LOG !old(reason) -> ^new|reopen_when(dep:redis>=5.0.0)"
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "package-lock.json"
            lock.write_text(json.dumps({
                "packages": {"node_modules/redis": {"version": f"https://user:{secret}@example.invalid/{token}"}}
            }), encoding="utf-8")
            result = ail_mcp.flag_reopen(payload, [str(lock)], root=tmp)
            blob = json.dumps(result["flags"])
            self.assertNotIn(token, blob)
            self.assertNotIn(secret, blob)
            old = os.getcwd()
            os.chdir(tmp)
            try:
                text = ail_mcp.flag_reopen_state(payload, str(lock))
            finally:
                os.chdir(old)
            self.assertNotIn(token, text)
            self.assertNotIn(secret, text)

    def test_path_traversal_and_absolute_escape_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            target = Path(outside) / "package-lock.json"
            target.write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError):
                ail_mcp.parse_lockfile(str(target), root=tmp)
            with self.assertRaises(ValueError):
                ail_mcp.parse_lockfile("../" + Path(outside).name + "/package-lock.json", root=tmp)

    def test_symlinked_parent_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            real = Path(outside) / "package-lock.json"
            real.write_text(json.dumps({"packages": {"node_modules/redis": {"version": "5.0.0"}}}), encoding="utf-8")
            link = Path(tmp) / "linked"
            link.symlink_to(outside)
            with self.assertRaises(ValueError):
                ail_mcp.parse_lockfile(str(link / "package-lock.json"), root=tmp)

    def test_oversized_lockfile_is_rejected_before_unbounded_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "package-lock.json"
            path.write_bytes(b"{" + b"a" * (ail_mcp.MAX_LOCKFILE_CHARS + 10))
            with self.assertRaises(ValueError):
                ail_mcp.parse_lockfile(path, root=tmp)

    def test_list_root_json_does_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("Pipfile.lock", "composer.lock"):
                path = Path(tmp) / name
                path.write_text("[]", encoding="utf-8")
                with self.assertRaises(ValueError):
                    ail_mcp.parse_lockfile(path, root=tmp)


class MemPinCompactTests(unittest.TestCase):
    def test_cannot_archive_or_merge_mem_referenced_by_pins(self):
        payload = (
            "!AILv1\n"
            "@MEM $1=Auth $2=db.py $3=Celery_Redis $4=redis\n"
            "@LOG chose(^$3_acks_late over !bg because lost) +pin\n"
            "@CTX other\n"
        )
        doc = ail_mcp.parse(payload)
        ids = {e["tag"] + e["id"]: e["id"] for e in doc["entries"]}
        mem, pinned, other = doc["entries"][0]["id"], doc["entries"][1]["id"], doc["entries"][2]["id"]
        archive_plan = [
            {"id": mem, "action": "archive"},
            {"id": pinned, "action": "retain"},
            {"id": other, "action": "retain"},
        ]
        with self.assertRaises(ail_mcp.CompactionError):
            ail_mcp.compact(payload, archive_plan)
        merge_plan = [
            {"ids": [mem, other], "action": "merge", "line": "@CTX merged"},
            {"id": pinned, "action": "retain"},
        ]
        with self.assertRaises(ail_mcp.CompactionError):
            ail_mcp.compact(payload, merge_plan)
        kept = ail_mcp.compact(payload)
        hydrated = ail_mcp.hydrate(kept["ail_payload"])
        self.assertIn("Celery_Redis_acks_late", hydrated)
        self.assertNotIn("|from:", hydrated)


class BudgetRegressionTests(unittest.TestCase):
    def _big(self, n=300):
        lines = ["!AILv1", "@CTX pin_guardrail +pin", "@LOG !hard(reason) -> ^keep"]
        lines += [f"@CTX ordinary_context_line_{i:03d}_" + ("x" * 20) for i in range(n)]
        return "\n".join(lines)

    def test_300_entries_respect_char_and_token_budgets(self):
        payload = self._big()
        cut = ail_mcp.hydrate(payload, max_chars=300)
        self.assertLessEqual(len(cut), 300)
        self.assertIn("[PINNED]", cut)
        tok = ail_mcp.hydrate(payload, max_tokens=50)
        self.assertLessEqual(ail_mcp.count_tokens(tok), 50)
        both = ail_mcp.hydrate(payload, max_chars=300, max_tokens=50)
        self.assertLessEqual(len(both), 300)
        self.assertLessEqual(ail_mcp.count_tokens(both), 50)

    def test_unpinned_hard_log_outranks_ordinary_context(self):
        payload = self._big(20)
        cut = ail_mcp.hydrate(payload, max_chars=220)
        self.assertIn("HARD !hard(reason) -> ^keep", cut)

    def test_unknown_entries_are_rejected(self):
        payload = "!AILv1\n@CTX pin +pin\n@CTX other\n"
        with self.assertRaises(ValueError):
            ail_mcp.hydrate(payload, entries="e99")


class CompactValidationTests(unittest.TestCase):
    def test_merge_rejects_newlines_archive_and_forged_from(self):
        payload = "!AILv1\n@CTX a\n@CTX b\n@CTX pin +pin\n"
        doc = ail_mcp.parse(payload)
        a, b, pin = [e["id"] for e in doc["entries"]]
        base = [{"id": pin, "action": "retain"}]
        with self.assertRaises(ail_mcp.CompactionError):
            ail_mcp.compact(payload, base + [{"ids": [a, b], "action": "merge", "line": "@CTX x\n@CTX y"}])
        with self.assertRaises(ail_mcp.CompactionError):
            ail_mcp.compact(payload, base + [{"ids": [a, b], "action": "merge", "line": "@ARCHIVE e1 @CTX x"}])
        with self.assertRaises(ail_mcp.CompactionError):
            ail_mcp.compact(payload, base + [{"ids": [a, b], "action": "merge",
                                              "line": f"@CTX merged|from:{a},{pin}"}])

    def test_retain_cannot_rewrite_pinned_and_keeps_order(self):
        payload = "!AILv1\n@CTX first +pin\n@CTX second\n"
        doc = ail_mcp.parse(payload)
        pin, other = doc["entries"][0]["id"], doc["entries"][1]["id"]
        with self.assertRaises(ail_mcp.CompactionError):
            ail_mcp.compact(payload, [
                {"id": other, "action": "retain"},
                {"id": pin, "action": "retain", "line": "@CTX rewritten"},
            ])
        result = ail_mcp.compact(payload, [
            {"id": other, "action": "retain"},
            {"id": pin, "action": "retain"},
        ])
        body = [line for line in result["ail_payload"].splitlines() if line.startswith("@CTX")]
        self.assertEqual(body[0], "@CTX first +pin")

    def test_hard_log_cannot_merge_into_ctx_or_archive(self):
        payload = "!AILv1\n@LOG !old(reason) -> ^new\n@CTX note\n"
        doc = ail_mcp.parse(payload)
        log, ctx = doc["entries"][0]["id"], doc["entries"][1]["id"]
        with self.assertRaises(ail_mcp.CompactionError):
            ail_mcp.compact(payload, [{"ids": [log, ctx], "action": "merge", "line": "@CTX merged"}])
        with self.assertRaises(ail_mcp.CompactionError):
            ail_mcp.compact(payload, [{"id": log, "action": "archive"}, {"id": ctx, "action": "retain"}])


class UxCliTests(unittest.TestCase):
    def test_compact_plan_file_and_inline_json(self):
        payload = "!AILv1\n@CTX a\n@CTX b\n"
        plan = [{"id": "e1", "action": "retain"}, {"id": "e2", "action": "retain"}]
        with in_temp_dir() as d:
            (d / "session.ail").write_text(payload, encoding="utf-8")
            (d / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
            self.assertEqual(ail_mcp.main(["compact", "-f", "session.ail", "--plan", "plan.json"]), 0)
            self.assertEqual(ail_mcp.main(["compact", "-f", "session.ail", "--plan", json.dumps(plan)]), 0)

    def test_cli_help_is_subcommand_specific(self):
        with self.assertRaises(SystemExit) as ctx:
            ail_mcp.main(["compact", "--help"])
        self.assertEqual(ctx.exception.code, 0)

    def test_flag_reopen_none_previous_and_file_qualifier(self):
        payload = "!AILv1\n@LOG !old(reason) -> ^new|reopen_when(dep:poetry.lock:redis>=5.0.0)"
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "package-lock.json").write_text(json.dumps({
                "packages": {"node_modules/redis": {"version": "5.1.0"}}
            }), encoding="utf-8")
            (Path(tmp) / "poetry.lock").write_text('name = "redis"\nversion = "4.0.0"\n', encoding="utf-8")
            result = ail_mcp.flag_reopen(
                payload, ["package-lock.json", "poetry.lock"], root=tmp)
            self.assertEqual(result["flags"], [])
            old = os.getcwd()
            os.chdir(tmp)
            try:
                text = ail_mcp.flag_reopen_state(payload, "poetry.lock")
            finally:
                os.chdir(old)
            self.assertNotIn("None", text)

    def test_version_comparator_edges(self):
        self.assertTrue(ail_mcp.version_satisfies("1.0.0", "==", "1.0"))
        self.assertFalse(ail_mcp.version_satisfies("not-a-version", ">=", "5.0.0"))
        self.assertTrue(ail_mcp.version_satisfies("1.0.0", ">", "1.0.0-alpha"))
        self.assertTrue(ail_mcp.version_satisfies("0.2.9", "^", "0.2.3"))
        self.assertFalse(ail_mcp.version_satisfies("0.3.0", "^", "0.2.3"))

    def test_nested_node_modules_does_not_override_top_level(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "package-lock.json"
            path.write_text(json.dumps({
                "packages": {
                    "node_modules/redis": {"version": "5.1.0"},
                    "node_modules/foo/node_modules/redis": {"version": "3.0.0"},
                }
            }), encoding="utf-8")
            deps = ail_mcp.parse_lockfile(path, root=tmp)
            self.assertEqual(deps["redis"], "5.1.0")

    def test_mcp_flag_reopen_has_no_caller_root(self):
        params = inspect.signature(ail_mcp.flag_reopen_state).parameters
        self.assertEqual(list(params), ["ail_block", "lockfiles", "previous_lockfiles"])
        self.assertNotIn("root", params)

    def test_mcp_flag_reopen_confines_to_cwd_or_env_root(self):
        payload = "!AILv1\n@LOG !old(reason) -> ^new|reopen_when(dep:redis>=5.0.0)"
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            (Path(tmp) / "package-lock.json").write_text(json.dumps({
                "packages": {"node_modules/redis": {"version": "5.1.0"}}
            }), encoding="utf-8")
            escaped = Path(outside) / "package-lock.json"
            escaped.write_text(json.dumps({
                "packages": {"node_modules/redis": {"version": "9.0.0"}}
            }), encoding="utf-8")
            old = os.getcwd()
            os.chdir(tmp)
            try:
                inside = ail_mcp.flag_reopen_state(payload, "package-lock.json")
                self.assertIn("5.1.0", inside)
                with self.assertRaises(ValueError):
                    ail_mcp.flag_reopen_state(payload, str(escaped))
                os.environ["AIL_LOCKFILE_ROOT"] = outside
                hosted = ail_mcp.flag_reopen_state(payload, "package-lock.json")
                self.assertIn("9.0.0", hosted)
            finally:
                os.environ.pop("AIL_LOCKFILE_ROOT", None)
                os.chdir(old)

    def test_compact_state_round_trips_through_hydrate_state(self):
        payload = "!AILv1\n@CTX keep\n@CTX stale\n"
        compacted = ail_mcp.compact_state(payload, json.dumps([
            {"id": "e1", "action": "retain"},
            {"id": "e2", "action": "archive"},
        ]))
        hydrated = ail_mcp.hydrate_state(compacted)
        self.assertIn("keep", hydrated)
        self.assertNotIn("Accounting", hydrated)


if __name__ == "__main__":
    unittest.main()
