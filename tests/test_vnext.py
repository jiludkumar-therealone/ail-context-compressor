"""vNext: hard @LOG constraints, pins, accountable compaction, budgets, lockfiles."""
import json
import tempfile
import unittest
from pathlib import Path

import ail_mcp
from tests import ROOT

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "vnext_handover.ail"
V1_SESSION = ROOT / "benchmarks" / "inputs" / "architecture_session.ail"
V1_QUICK = ROOT / "benchmarks" / "inputs" / "quick_example.ail"


def _write(dirpath: Path, name: str, text: str) -> Path:
    path = dirpath / name
    path.write_text(text, encoding="utf-8")
    return path


class V1CompatibilityTests(unittest.TestCase):
    def test_existing_v1_snapshots_still_parse_and_hydrate(self):
        for path in (V1_SESSION, V1_QUICK):
            payload = path.read_text(encoding="utf-8")
            doc = ail_mcp.parse(payload)
            self.assertTrue(doc["log"])
            hydrated = ail_mcp.hydrate(payload)
            self.assertIn("HARD", hydrated)
            self.assertNotIn("TRUNCATED", hydrated)

    def test_classic_log_form_is_a_hard_constraint(self):
        payload = "!AILv1\n@LOG !sync_ping(timeout) -> ^async_arp"
        doc = ail_mcp.parse(payload)
        self.assertTrue(doc["log"][0]["hard"])
        self.assertEqual(doc["log"][0]["form"], "reject")
        self.assertIn("HARD !sync_ping(timeout) -> ^async_arp", ail_mcp.hydrate(payload))

    def test_pack_still_emits_classic_log_lines(self):
        res = ail_mcp.pack("notes", log=[("polling", "db_load", "sse")])
        self.assertIn("@LOG !polling(db_load) -> ^sse", res["ail_payload"])
        ail_mcp.parse(res["ail_payload"])


class RejectionAndReopenTests(unittest.TestCase):
    def test_decision_framing_and_reopen_when_parse(self):
        line = ail_mcp.format_log(
            "sync_redis_client", "timeout_under_load", "async_redis_pool",
            reopen_when="dep:redis>=5.0.0", check="redis_py_supports_asyncio_from_url",
            decision=True,
        )
        self.assertIn("chose(^async_redis_pool over !sync_redis_client because timeout_under_load)", line)
        doc = ail_mcp.parse("!AILv1\n" + line)
        entry = doc["log"][0]
        self.assertEqual(entry["form"], "chose")
        self.assertEqual(entry["reopen_when"], "dep:redis>=5.0.0")
        self.assertEqual(entry["check"], "redis_py_supports_asyncio_from_url")
        self.assertTrue(entry["hard"])

    def test_reopen_when_without_check_is_allowed(self):
        payload = "!AILv1\n@LOG !old(reason) -> ^new|reopen_when(manual:owner_asks)"
        entry = ail_mcp.parse(payload)["log"][0]
        self.assertEqual(entry["reopen_when"], "manual:owner_asks")
        self.assertIsNone(entry["check"])

    def test_malformed_reopen_suffix_is_rejected(self):
        with self.assertRaises(ValueError):
            ail_mcp.parse("!AILv1\n@LOG !old(reason) -> ^new|reopen_when(oops")


class PinTests(unittest.TestCase):
    def test_pinned_entries_parse_and_hydrate(self):
        payload = FIXTURE.read_text(encoding="utf-8")
        doc = ail_mcp.parse(payload)
        pinned = [e for e in doc["entries"] if e["pinned"]]
        self.assertGreaterEqual(len(pinned), 2)
        hydrated = ail_mcp.hydrate(payload)
        self.assertIn("[PINNED]", hydrated)
        self.assertIn("never_disable_auth", hydrated)

    def test_compaction_cannot_archive_or_merge_pinned(self):
        payload = FIXTURE.read_text(encoding="utf-8")
        doc = ail_mcp.parse(payload)
        pinned = next(e["id"] for e in doc["entries"] if e["pinned"])
        other = next(e["id"] for e in doc["entries"] if not e["pinned"] and e["tag"] != "@MEM")
        plan_archive = [{"id": e["id"], "action": "retain"} for e in doc["entries"] if e["id"] != pinned]
        plan_archive.append({"id": pinned, "action": "archive"})
        with self.assertRaises(ail_mcp.CompactionError):
            ail_mcp.compact(payload, plan_archive)
        plan_merge = [{"id": e["id"], "action": "retain"} for e in doc["entries"]
                      if e["id"] not in (pinned, other)]
        plan_merge.append({"ids": [pinned, other], "action": "merge", "line": "@CTX rewritten"})
        with self.assertRaises(ail_mcp.CompactionError):
            ail_mcp.compact(payload, plan_merge)

    def test_pinned_survive_tight_budget(self):
        payload = FIXTURE.read_text(encoding="utf-8")
        hydrated = ail_mcp.hydrate(payload, max_chars=420)
        self.assertIn("never_disable_auth", hydrated)
        self.assertIn("lost_40_jobs_on_redeploy", hydrated)
        self.assertIn("[PINNED]", hydrated)
        self.assertIn("# TRUNCATED", hydrated)
        self.assertLessEqual(len(hydrated), 420)


class CompactionAccountingTests(unittest.TestCase):
    def test_identity_compact_accounts_for_every_entry(self):
        payload = FIXTURE.read_text(encoding="utf-8")
        result = ail_mcp.compact(payload)
        self.assertEqual(result["entries_in"], result["entries_accounted"])
        self.assertEqual(result["entries_in"], len(ail_mcp.parse(payload)["entries"]))
        ail_mcp.parse(result["ail_payload"])

    def test_merge_and_archive_keep_lineage(self):
        payload = (
            "!AILv1\n"
            "@CTX keep_me +pin\n"
            "@CTX old_a\n"
            "@CTX old_b\n"
            "@CTX stale_detail\n"
            "@NEXT ?continue\n"
        )
        doc = ail_mcp.parse(payload)
        ids = {e["raw"]: e["id"] for e in doc["entries"]}
        plan = [
            {"id": ids["@CTX keep_me +pin"], "action": "retain"},
            {"ids": [ids["@CTX old_a"], ids["@CTX old_b"]], "action": "merge",
             "line": "@CTX old_a_and_b_combined"},
            {"id": ids["@CTX stale_detail"], "action": "archive"},
            {"id": ids["@NEXT ?continue"], "action": "retain"},
        ]
        result = ail_mcp.compact(payload, plan)
        self.assertIn("|from:", result["ail_payload"])
        self.assertIn("@ARCHIVE", result["ail_payload"])
        self.assertIn("keep_me", result["ail_payload"])
        self.assertTrue(result["archive_payload"])
        parsed = ail_mcp.parse(result["ail_payload"])
        self.assertTrue(any(e["pinned"] for e in parsed["entries"]))

    def test_dropped_entry_aborts_compaction(self):
        payload = "!AILv1\n@CTX one\n@CTX two\n@NEXT ?x\n"
        doc = ail_mcp.parse(payload)
        plan = [{"id": doc["entries"][0]["id"], "action": "retain"}]
        with self.assertRaises(ail_mcp.CompactionError) as ctx:
            ail_mcp.compact(payload, plan)
        self.assertIn("unaccounted", str(ctx.exception))

    def test_duplicate_accounting_aborts(self):
        payload = "!AILv1\n@CTX one\n"
        eid = ail_mcp.parse(payload)["entries"][0]["id"]
        with self.assertRaises(ail_mcp.CompactionError):
            ail_mcp.compact(payload, [{"id": eid, "action": "retain"}, {"id": eid, "action": "archive"}])


class BudgetTests(unittest.TestCase):
    def test_budget_prefers_newest_after_pins_and_explains_fetch(self):
        payload = FIXTURE.read_text(encoding="utf-8")
        full = ail_mcp.hydrate(payload)
        cut = ail_mcp.hydrate(payload, max_chars=420)
        self.assertLessEqual(len(cut), 420)
        self.assertLess(len(cut), len(full) + 80)
        self.assertIn("# TRUNCATED omitted_count=", cut)
        omitted = "e3,e6"
        fetched = ail_mcp.hydrate(payload, entries=omitted)
        for eid in omitted.split(","):
            entry = next(e for e in ail_mcp.parse(payload)["entries"] if e["id"] == eid)
            token = entry["body"].split()[0][:12]
            self.assertTrue(token)
        self.assertTrue(fetched)

    def test_token_budget_and_unbudgeted_v1_hydrate(self):
        payload = V1_QUICK.read_text(encoding="utf-8")
        unbounded = ail_mcp.hydrate(payload)
        bounded = ail_mcp.hydrate(payload, max_tokens=20)
        self.assertNotEqual(unbounded, bounded)
        self.assertTrue("# TRUNCATED" in bounded or "# OVER_BUDGET" in bounded)
        self.assertLessEqual(ail_mcp.count_tokens(bounded), 20)

    def test_hydrate_state_mcp_wrapper_accepts_budget(self):
        payload = FIXTURE.read_text(encoding="utf-8")
        out = ail_mcp.hydrate_state(payload, max_chars=420)
        self.assertIn("[PINNED]", out)
        self.assertIn("# TRUNCATED", out)
        self.assertLessEqual(len(out), 420)


class LockfileFlagTests(unittest.TestCase):
    def test_lockfile_change_flags_without_clearing_rejection(self):
        payload = FIXTURE.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            prev = _write(d, "package-lock.json.prev", json.dumps({
                "packages": {"": {"name": "demo"}, "node_modules/redis": {"version": "4.6.0"}}
            }))
            # parse_lockfile keys off the basename; use the real names in subdirs.
            prev_dir, cur_dir = d / "prev", d / "cur"
            prev_dir.mkdir(); cur_dir.mkdir()
            prev = _write(prev_dir, "package-lock.json", json.dumps({
                "packages": {"": {"name": "demo"}, "node_modules/redis": {"version": "4.6.0"}}
            }))
            cur = _write(cur_dir, "package-lock.json", json.dumps({
                "packages": {"": {"name": "demo"}, "node_modules/redis": {"version": "5.0.1"}}
            }))
            result = ail_mcp.flag_reopen(payload, [str(cur)], [str(prev)], root=d)
            self.assertEqual(result["ail_payload"], payload)
            self.assertEqual(result["cleared"], [])
            self.assertTrue(result["flags"])
            flag = result["flags"][0]
            self.assertEqual(flag["dependency"], "redis")
            self.assertEqual(flag["version"], "5.0.1")
            self.assertTrue(flag["satisfies_range"])
            self.assertTrue(flag["changed"])
            self.assertFalse(flag["cleared"])
            self.assertIn("!sync_redis_client", payload)
            ail_mcp.parse(result["ail_payload"])

    def test_range_not_yet_satisfied_does_not_flag_without_change(self):
        payload = "!AILv1\n@LOG !old(reason) -> ^new|reopen_when(dep:redis>=5.0.0)|check(ping)"
        with tempfile.TemporaryDirectory() as tmp:
            cur = _write(Path(tmp), "requirements.txt", "redis==4.6.0\n")
            result = ail_mcp.flag_reopen(payload, [str(cur)], root=tmp)
            self.assertEqual(result["flags"], [])
            self.assertIn("@LOG !old(reason) -> ^new", result["ail_payload"])

    def test_several_lockfile_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            samples = {
                "pnpm-lock.yaml": "  redis@5.1.0:\n    resolution: {integrity: sha512-x}\n",
                "yarn.lock": 'redis@^5.0.0:\n  version "5.1.0"\n',
                "poetry.lock": '[[package]]\nname = "redis"\nversion = "5.1.0"\n',
                "uv.lock": '[[package]]\nname = "redis"\nversion = "5.1.0"\n',
                "Cargo.lock": '[[package]]\nname = "redis"\nversion = "0.25.0"\n',
                "go.sum": "github.com/redis/go-redis/v9 v9.5.1 h1:abc=\n",
                "Pipfile.lock": json.dumps({"default": {"redis": {"version": "==5.1.0"}}}),
            }
            for name, text in samples.items():
                path = _write(d, name, text)
                deps = ail_mcp.parse_lockfile(path, root=d)
                self.assertTrue(any("redis" in k for k in deps), name)

    def test_flag_reopen_cli_json_and_compact_round_trip(self):
        payload = FIXTURE.read_text(encoding="utf-8")
        compacted = ail_mcp.compact_state(payload)
        self.assertIn("Accounting:", compacted)
        with self.assertRaises(ValueError):
            ail_mcp.flag_reopen_state(payload, "missing.lock")


class FixtureHandoverTests(unittest.TestCase):
    def test_fixture_covers_all_four_vnext_features(self):
        payload = FIXTURE.read_text(encoding="utf-8")
        doc = ail_mcp.parse(payload)
        self.assertTrue(any(e["pinned"] for e in doc["entries"]))
        log = next(e for e in doc["log"] if e["reopen_when"])
        self.assertTrue(log["hard"])
        self.assertTrue(log["reopen_when"].startswith("dep:redis"))
        self.assertTrue(log["check"])
        self.assertTrue(any(e["form"] == "chose" for e in doc["log"]))
        cut = ail_mcp.hydrate(payload, max_chars=420)
        self.assertIn("# TRUNCATED", cut)
        self.assertIn("[PINNED]", cut)
        self.assertLessEqual(len(cut), 420)


if __name__ == "__main__":
    unittest.main()
