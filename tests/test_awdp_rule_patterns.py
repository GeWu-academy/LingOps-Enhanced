import json
import re
from pathlib import Path
import unittest

LIB_DIR = Path(__file__).resolve().parents[1] / 'ext' / 'tools' / 'awdp-lib-extra'
LIB_FILES = [
    '07-knowledge-php-py.json',
    '08-knowledge-java-node-go.json',
    '09-knowledge-web.json',
    '10-rules.json',
    '12-rules-cve.json',
]


def load_rules():
    rules = {}
    for name in LIB_FILES:
        data = json.loads((LIB_DIR / name).read_text(encoding='utf-8'))

        def walk(node):
            if isinstance(node, dict):
                if node.get('rule_id') and node.get('pattern'):
                    rules[node['rule_id']] = node['pattern']
                for value in node.values():
                    walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)

        walk(data)
    return rules


class AwdpRulePatternTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules()

    def assert_match(self, rule_id, sample, expected=True):
        pattern = self.rules[rule_id]
        hit = bool(re.search(pattern, sample))
        self.assertEqual(hit, expected,
                         '%s 对 %r 的匹配结果为 %s（pattern=%r）'
                         % (rule_id, sample, hit, pattern))

    def test_every_regex_pattern_compiles(self):
        for rule_id, pattern in self.rules.items():
            with self.subTest(rule_id=rule_id):
                re.compile(pattern)

    def test_sensitive_file_references(self):
        self.assert_match('kbphp-info-3', "$env = parse_ini_file(__DIR__ . '/.env');")
        self.assert_match('kbphp-info-3', "require '.git/config';")
        self.assert_match('kbphp-info-3', "readfile('/var/www/composer.lock');")
        self.assert_match('kbphp-info-3', "$environment = 'prod';", expected=False)

    def test_log_inclusion_and_poisoning(self):
        self.assert_match('kbphp-write-3', "include 'debug.log';")
        self.assert_match('kblog-2', "include 'app.log';")
        self.assert_match('kblog-1', "error_log($_GET['q']);")

    def test_command_and_sql_concatenation(self):
        self.assert_match('kbpy-rce-3', 'os.system(f"ping {host}")')
        self.assert_match('kbpy-sqli-3', ".extra('select * from t where id = ' + uid)")
        self.assert_match('kbnode-rce-1', "child_process.exec(`ping ${host}`)")
        self.assert_match('kbnode-sqli-1', "db.query(`select * from users where id = ${id}`)")
        self.assert_match('kbnode-sqli-3', "where: `id = ${id}`")
        self.assert_match('kbgo-sqli-1', "db.Raw(`select * from t where id = ${id}`)")
        self.assert_match('kbxpath-3', 'XPathExpression expr = xp.compile("/u[" + name + "]");')

    def test_actuator_wildcard_requires_star(self):
        for rule_id in ('kbcve-22947-1', 'kbjava-act-1'):
            self.assert_match(rule_id, 'management.endpoints.web.exposure.include=*')
            self.assert_match(rule_id,
                              'management.endpoints.web.exposure.include=health',
                              expected=False)

    def test_upload_directory_executable(self):
        self.assert_match('kbupload-3', 'rm -f /var/www/uploads/shell.php')

    def test_fingerprint_suffixes(self):
        self.assert_match('x2-fp-dotfile-1', r'location ~ /\. { deny all; }')
        self.assert_match('x2-fp-backup-1', '/var/www/config.php.bak')
        self.assert_match('x2-fp-git-1', '[core]\n\trepositoryformatversion = 0')
        self.assert_match('x2-fp-swagger-1', 'GET /openapi.json')
        self.assert_match('x2-fp-druid-1', 'GET /druid/index.html')
        self.assert_match('x2-fp-docker-1', 'unix:///var/run/docker.sock')

    def test_obfuscated_eval_hex_string(self):
        self.assert_match('x3-php-eval-obfuscated', r'$a = "\x65\x76\x61\x6c";')


if __name__ == '__main__':
    unittest.main()
