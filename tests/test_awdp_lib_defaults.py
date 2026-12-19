import importlib.util
import sqlite3
from pathlib import Path
import unittest

TOOLS = Path(__file__).resolve().parents[1] / "ext" / "tools"
spec = importlib.util.spec_from_file_location("awdp_lib", TOOLS / "awdp_lib.py")
awdp_lib = importlib.util.module_from_spec(spec)
spec.loader.exec_module(awdp_lib)

SCHEMA = """
CREATE TABLE vulnerability_scan_rules (
  id integer PRIMARY KEY AUTOINCREMENT, created_at datetime, updated_at datetime,
  name text NOT NULL, rule_id text NOT NULL UNIQUE, language text NOT NULL, framework text,
  category text NOT NULL, severity text NOT NULL DEFAULT "high",
  confidence text DEFAULT "medium", description text,
  type text NOT NULL DEFAULT "regex", pattern text NOT NULL, exclude_pattern text,
  priority integer DEFAULT 5, fix_suggestion text, template_id integer,
  source_type text DEFAULT "builtin", hit_count_total integer DEFAULT 0,
  last_hit_at datetime, is_builtin numeric DEFAULT false, is_active numeric DEFAULT true
);
CREATE TABLE vulnerability_templates (
  id integer PRIMARY KEY AUTOINCREMENT, created_at datetime, updated_at datetime,
  name text NOT NULL, category text NOT NULL, language text NOT NULL, framework text,
  severity text NOT NULL DEFAULT "high", description text,
  danger_functions text, code_patterns text, input_sources text, match_rules text,
  fix_fast_method text, fix_secure_method text, fix_code_example text,
  fix_code_language text, fix_summary text, exploit_tip text, waf_template text,
  waf_dependencies text, whitelist_rule text, blacklist_rule text, framework_fix text,
  bypass_methods text, false_positive text, tags text, "references" text,
  source_type text DEFAULT "builtin", is_builtin numeric DEFAULT false,
  is_active numeric DEFAULT true
);
"""


class AwdpLibDefaultsTests(unittest.TestCase):
    def setUp(self):
        self.con = sqlite3.connect(":memory:")
        self.con.executescript(SCHEMA)

    def tearDown(self):
        self.con.close()

    def rule(self, rule_id):
        cur = self.con.execute("select name,severity,confidence,type,priority,framework,"
                               "source_type,is_builtin,is_active from vulnerability_scan_rules "
                               "where rule_id=?", (rule_id,))
        return cur.fetchone()

    def test_sparse_rule_gets_schema_defaults_instead_of_not_null_failure(self):
        awdp_lib.upsert_rules(self.con, [{
            "name": "sparse", "rule_id": "sparse-1", "language": "php",
            "category": "rce", "pattern": "system\\(",
        }])
        self.assertEqual(self.rule("sparse-1"),
                         ("sparse", "high", "medium", "regex", 5, "", "builtin", 1, 1))

    def test_sparse_rule_update_keeps_existing_values(self):
        awdp_lib.upsert_rules(self.con, [{
            "name": "full", "rule_id": "full-1", "language": "php", "category": "rce",
            "severity": "critical", "confidence": "high", "framework": "thinkphp",
            "source_type": "custom", "priority": 9, "pattern": "old",
        }])
        awdp_lib.upsert_rules(self.con, [{"name": "full", "rule_id": "full-1",
                                          "language": "php", "category": "rce",
                                          "pattern": "new"}])
        self.assertEqual(self.rule("full-1"),
                         ("full", "critical", "high", "regex", 9, "thinkphp",
                          "custom", 1, 1))

    def test_sparse_knowledge_gets_defaults(self):
        awdp_lib.upsert_knowledge(self.con, [{
            "name": "K1", "category": "rce", "language": "php",
        }])
        cur = self.con.execute("select severity,source_type,is_builtin,is_active "
                               "from vulnerability_templates where name='K1'")
        self.assertEqual(cur.fetchone(), ("high", "builtin", 1, 1))

    def test_sparse_knowledge_update_keeps_existing_text(self):
        awdp_lib.upsert_knowledge(self.con, [{
            "name": "K2", "category": "rce", "language": "php",
            "fix_summary": "old", "description": "keep me",
        }])
        awdp_lib.upsert_knowledge(self.con, [{"name": "K2", "fix_summary": "new"}])
        cur = self.con.execute("select description,fix_summary from vulnerability_templates "
                               "where name='K2'")
        self.assertEqual(cur.fetchone(), ("keep me", "new"))


if __name__ == "__main__":
    unittest.main()
